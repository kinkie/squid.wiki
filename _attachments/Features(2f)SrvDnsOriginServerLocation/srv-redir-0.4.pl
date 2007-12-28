#!/usr/bin/perl
#
# Author and (C): Francesco Chemolli <kinkie@squid-cache.org>
#
# Version 0.4
#
# This redirector implement a working proof-of-concept for using
#  DNS "SRV" type records to locate origin servers.
#
# RFC2782-compliant
# NOT compliant to andrews' draft yet
#
# For specifications see:
#      http://www.ietf.org/rfc/rfc2782.txt
#      http://www.anta.net/nic/draft-andrews-http-srv-01.shtml
#
#
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program; if not, write to the Free Software
#  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111, USA.
#
#
#  Revision history:
#  0.2: First released version. Works, negative caching implented.
#  0.4: Implemented positive caching and DNS caching
#       Implementd peer selection algorithm and session affinity

########## TUNEABLES ###########
my $negative_cache_ttl=60; #seconds
my $debug_enabled=0;

######## TUNEABLES END #########
my %negative_cache=(); #format: hostname -> expiry_timestamp. If host is here
                       #  no SRV records are available for it
my %dnscache=();
#format: "hostname" -> { 'exp' => expiry_timestamp, 'data' => \@ Net::DNS::SRV}
my %positive_cache=();
#format: (request) "clientip/req_hostname" -> ( 
#  "exp" => expiry_timestamp,
#  "data" => ( @ of "host:port" in preference order)
#   )
# NOTE: we can't really determine an origin server's availability,
#       so we'll fake it.

$|=1;
use URI::URL;
use Net::DNS;
use Data::Dumper;
use Socket qw(inet_aton);

my $res=Net::DNS::Resolver->new;

my ($url, $addr, $fqdn, $ident, $method);
while (<>) {
	chomp;
	dbg ("got string '$_'");
	($url, $addr, $fqdn, $ident, $method,$extra) = m:(\S*) (\S*)/(\S*) (\S*) (\S*) ?(.*):;

	# only apply to HTTP, it's a POC after all
	unless ($url =~ m!^http://!) {
		print "\n";
		dbg("url '$url' is not http.Skipping");
		next;
	}
	#normalize URL
	$url = url $url;                    # also removes default port number
	unless (defined $url) {
		print "\n";
		dbg("couldn't parse url. Skipping");
		next;
	}
	
	#TODO: handle the case of nonstandard ports as per specs.
	$host=lc ($url->host);
	dbg ("got host $host");
	
	#TODO: every once in a while sweep the cache to get rid of junk
	#TODO: use shared memory for the cache?
	if (negative_cache_lookup($host)) {
		dbg("negative cache lookup hit. Preserving request");
		print "\n";
		next;
	}
	
	my $orgins;
	unless ($origins=positive_cache_lookup($host,$addr)) { 
		#positive cache miss
		my ($records,@records);

		unless ($records=dnscache_lookup($host)) {
			#dns cache miss
			my $query=$res->query("_http._tcp.$host","SRV");

			unless (defined $query) { #no srv-record. return.
				dbg("DNS lookup failed. Preserving request");
				print "\n";
				negative_cache_store($host);
				next;
			}
			#rrsort also filters by RRtype
			@records=Net::DNS::rrsort("SRV","priority",
				$query->answer);
			if ($#records == -1) { #empty result-set. return
				print "\n";
				dbg("No DNS SRV records. Preserving request");
				negative_cache_store($host);
				next;
			}

			#store into cache
			$records=\@records;
			dnscache_store($host,$records);
		}
		#$records now contains a ref to array (RRset), or we can't
		# have reached this point
		$origins=build_cache_entry(@{$records});
		positive_cache_store($host,$addr,$records[0]->ttl,$origins);
	}
	
	my $parent=choose_parent($origins);
	dbg ("got new parent: $parent");

	$url->host(lc $parent); #will it stick? We're also sending the port..
	print $url."\n"; #host found. redirect.
	dbg ("sending $url");
}

#in: output of Net::DNS::rrsort
#out: ref to data ready to be added to positive cache.
#  Assumption: TTL is held the same for all SRV records in the rrset
sub build_cache_entry {
	my (%rv)=();
	$rv{exp}=time+$_[0]->ttl;
	foreach (@_) {
		$_->{myweight}=rand($_->{weight});
	}
	my @sarr=sort 
		{ $a->{'priority'} <=> $b->{'priority'} || 
			$b->{'myweight'} <=> $a->{'myweight'} } 
		@_;
	my @data=();
	my @dbgdata=();
	foreach(@sarr) {
		push @data,$_->target.":".$_->port;
		if ($debug_enabled) {
			push @dbgdata,$_->target.":".$_->port."(p:".
				$_->priority.",w:".$_->weight.",pw:".
				$_->myweight;
		}
	}
	$rv{data}=\@data;
	if ($debug_enabled) {dbg("cached targets: ".Dumper(\@dbgdata));}
	else {dbg("cached targets: ".Dumper(\@data)); }
		
	dbg ("cached entry: ".Dumper(\%rv));
	return \%rv;
}

#TODO: squid should consider dead peers here.
#in: ref to positively-cached target
#out: 
sub choose_parent {
	my ($entry)=@_;
	dbg("choose_parent;\nEntry: ".Dumper($entry)."\n");

	#we know that the entry has not expired.
	return $entry->{data}->[0];
}

#in: string to be printed, without ending lf
sub dbg {
	return unless $debug_enabled;
	print STDERR "dns-redir[$$]: ",$_[0],"\n";
}

#in: array of numbers
#out: sum of those numbers
sub sum {
	my $rv=0;
	while ($_=shift @_) {$rv+=$_;}
	return $rv;
}


#in: hostname
#out: true if there is a negative cache entry for that host
sub negative_cache_lookup {
	my ($host)=@_;
	if (exists $negative_cache{$host} && $negative_cache{$host} > time) {
		dbg("negative cache hit for $host");
		return 1;
	}
	dbg("negative cache miss for $host");
	return 0;
}

#in: hostname
sub negative_cache_store {
	my ($host)=@_;
	$negative_cache{$host}=time+$negative_cache_ttl;
}

#in: hostname
#out: ref to array of Net::DNS::RR::SRV for the relevant domain, 
#     or undef if miss
sub dnscache_lookup {
	my ($host)=@_;
	if (exists $dnscache{$host} && $dnscache{$host}->{'exp'} > time) {
		dbg("dns cache hit for$host");
		return $dnscache{$host}->{'data'};
	}
	dbg("dns cache miss for $host");
	return undef;
}

#in: hostname, \@ Net::DNS::RR::SRV
#out: none
sub dnscache_store {
	my ($host,$rrset)=@_;
	my $expiry=time+(@{$rrset}[0])->ttl;
	my $entry={ exp => $expiry, data => $rrset };
	$dnscache{$host}=$entry;
}

sub dnscache_cleanup {
	my ($k,$v);
	my $t=time;
	my $count=0;
	while ( ($k,$v) = each %dnscache) {
		if ($v->{'exp'} < $t) {
			delete($dnscache{$k});
			$count++;
		}
	}
	dbg("dnscache_cleanup done. Cleaned $count entries");
}

#in: sought-for host, client ip
#out: ref to array of strings containing host:port, or undef
sub positive_cache_lookup {
	my ($host,$ip)=@_;
	my $cachekey="$host/$ip";
	if (exists $positive_cache{$cachekey} &&
		$positive_cache{$cachekey}->{'exp'} > time ) {
		dbg("positive_cache hit for $host/$ip");
		return $positive_cache{$cachekey}->{'data'};
	}
	dbg("positive_cache miss for $host/$ip");
	return undef;
}
#in: host, client ip, ttl, ref to array of strings containing host:port
sub positive_cache_store {
	my ($host,$ip,$ttl,$val)=@_;
	my $cachekey="$host/$ip";
	$positive_cache{$cachekey}={ 
		'exp' => time+$ttl, 
		'data' => $val
		};
}

sub positive_cache_clean {
	my ($k,$v);
	my $t=time;
	my $count=0;
	while ( ($k,$v) = each %positive_cache) {
		if ($v->{'exp'} < $t) {
			delete($positive_cache{$k});
			$count++;
		}
	}
	dbg("positive_cache_cleanup done. Cleaned $count entries");
}

#!/usr/bin/perl
#
# Author and (C): Francesco Chemolli <kinkie@squid-cache.org>
#
# This redirector implement a working proof-of-concept for using
#  DNS "SRV" type records to locate origin servers.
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

########## TUNEABLES ###########
my $negative_cache_ttl=60; #seconds
my $debug_enabled=0;

######## TUNEABLES END #########
my %negative_cache; #format: hostname -> expiry_timestamp
my %positive_cache; #format: hostname -> { "exp" => expiry_timestamp }


$|=1;
use URI::URL;
use Net::DNS;
use Data::Dumper;

my $res=Net::DNS::Resolver->new;

my ($url, $addr, $fqdn, $ident, $method);
while (<>) {
	chomp;
	dbg ("got string '$_'");
	($url, $addr, $fqdn, $ident, $method,$extra) = m:(\S*) (\S*)/(\S*) (\S*) (\S*) ?(.*):;

	# only apply to HTTP, it's a POC after all
	unless ($url =~ m!^http://!) {
		dbg("url '$url' is not http.Skipping");
		print "\n";
		next;
	}
	#normalize URL
	$url = url $url;                    # also removes default port number
	unless (defined $url) {
		dbg("couldn't parse url. Skipping");
		print "\n";
		next;
	}
	
	#TODO: handle the case of nonstandard ports as per specs.
	$host=lc ($url->host);
	dbg ("got host $host");
	
	#TODO: every once in a while sweep the cache to get rid of junk
	#TODO: use shared memory for the cache?
	if (exists $negative_cache{$host} && $negative_cache{$host} > time) {
		dbg ("negative cache hit");
		print "\n";
		next;
	}
	#TODO: add positive caching logic
	my $query=$res->query("_http._tcp.$host","SRV");
	
	unless (defined $query) { #no srv-record. return.
		$negative_cache{$host}=time+$negative_cache_ttl;
		print "\n";
		next;
	}

	my @records=Net::DNS::rrsort("SRV","priority",$query->answer);
	dbg("records: ".Dumper(@records));
	if ($#records == -1) { #empty result-set. return
		print "\n";
		next;
	}

	#TODO: use more sophisticated logic:
	# load-balancing + session affinity + availability monitoring
	
	$newhost=$records[0]->target;
	$newport=$records[0]->port;

	$url->host(lc $newhost);
	$url->port($newport);

	dbg ("sending $url");
	print $url."\n"; #host found. redirect.
}


sub dbg {
	return unless $debug_enabled;
	print STDERR "dns-redir[$$]: ",$_[0],"\n";
}

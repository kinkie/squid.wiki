#!/usr/bin/perl

#$password="CHANGETHIS";


$|=1;

unless (defined($password)) {
	die "Please define the password at the beginning of $0";
}

while (<>) {
	chomp;
	unless (m/^(\S+)\s+(\S+)$/) {
		print "ERR\n";
		next;
	}
	$user=$1;
	$pass=$2;
	if ($pass eq $password) {
		print "OK\n";
	} else {
		print "ERR\n";
	}
}

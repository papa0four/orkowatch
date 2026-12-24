# Lets in what it opened itself and SSH, and drops the rest by policy.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		ct state invalid drop
		iif "lo" accept
		tcp dport 22 accept
		icmp type echo-request accept
		ip6 nexthdr icmpv6 accept
	}
}
E

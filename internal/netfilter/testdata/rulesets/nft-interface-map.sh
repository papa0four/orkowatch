# Sends each interface to a chain of its own.
nft -f - <<'E'
table inet host {
	chain wan {
		tcp dport 22 accept
		drop
	}
	chain in {
		type filter hook input priority filter; policy accept;
		iifname vmap { "lo" : accept, "eth0" : jump wan }
	}
}
E

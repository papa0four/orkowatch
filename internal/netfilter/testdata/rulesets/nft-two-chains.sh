# One chain lets everything in and a later one drops it.
nft -f - <<'E'
table inet first {
	chain in {
		type filter hook input priority 0; policy accept;
		accept
	}
}
table inet second {
	chain in {
		type filter hook input priority 10; policy drop;
		tcp dport 22 accept
	}
}
E

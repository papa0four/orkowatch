# Drops the ports of common services and lets in the rest.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		tcp dport 1-1023 drop
		udp dport 1-1023 drop
	}
}
E

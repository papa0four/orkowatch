# Holds rules that stop nothing.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		counter
		tcp dport 22 accept
		ct state established accept
	}
}
E

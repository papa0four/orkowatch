# Blocks a list of addresses and lets in the rest, as fail2ban does.
nft -f - <<'E'
table inet host {
	set banned {
		type ipv4_addr
		elements = { 198.51.100.7 }
	}
	chain in {
		type filter hook input priority filter; policy accept;
		tcp dport 22 ip saddr @banned reject
	}
}
E

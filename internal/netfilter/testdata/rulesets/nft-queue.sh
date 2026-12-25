# may be unclear
# not read: the nftables expression queue
# Hands what is not SSH to a program.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		tcp dport 22 accept
		queue num 0 bypass
	}
}
E

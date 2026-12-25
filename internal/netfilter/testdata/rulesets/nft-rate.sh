# may be unclear
# Lets in some packets each minute and drops the rest.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		limit rate 5/minute accept
		drop
	}
}
E

# Would drop everything, but the table is dormant.
# protects nothing
nft -f - <<'E'
table inet host {
	flags dormant
	chain in {
		type filter hook input priority filter; policy accept;
		drop
	}
}
E

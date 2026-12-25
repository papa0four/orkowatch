# Drops TCP and lets in UDP.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		meta l4proto tcp drop
	}
}
E

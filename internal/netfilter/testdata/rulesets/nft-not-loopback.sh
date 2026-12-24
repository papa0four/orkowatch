# Drops what does not arrive from the host itself.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		iifname != "lo" drop
	}
}
E

# Drops what the host did not ask for, stated as a negation.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		ct state != { established, related } drop
	}
}
E

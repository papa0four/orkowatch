# Exempts packets from tracking after it has met them, which does nothing.
nft -f - <<'E'
table inet host {
	chain late {
		type filter hook prerouting priority 10; policy accept;
		notrack
	}
	chain in {
		type filter hook input priority filter; policy accept;
		ct state untracked accept
		ct state new drop
	}
}
E

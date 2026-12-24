# Drops all but one network, over both families.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		ip saddr != 10.0.0.0/8 drop
		ip6 saddr != fd00::/8 drop
	}
}
E

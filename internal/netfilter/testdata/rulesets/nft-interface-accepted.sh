# Drops by policy, but lets in all that the network interface receives.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		iifname "eth0" accept
	}
}
E

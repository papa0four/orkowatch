# Drops what comes by a way the host would not answer, and lets in the rest.
# protects nothing
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		fib saddr . iif oif missing drop
	}
}
E

# may be unclear
# Decides by what lies past the headers.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		@th,160,32 0x47455420 drop
	}
}
E

# Drops as packets enter from the wire.
nft -f - <<'E'
table netdev host {
	chain in {
		type filter hook ingress device "eth0" priority 0; policy drop;
		ip protocol tcp tcp dport 22 accept
		ether type arp accept
	}
}
E

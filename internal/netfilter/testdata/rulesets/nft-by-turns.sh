# may be unclear
# not read: the nftables expression numgen
# Drops each second packet.
nft add table inet t
nft 'add chain inet t c { type filter hook input priority 0; }'
nft add rule inet t c numgen inc mod 2 0 drop

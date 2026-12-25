# may be unclear
# not read: the iptables match u32, the iptables target NFQUEUE
# Drops by bytes of a packet, and hands others to a program.
iptables -A INPUT -m u32 --u32 "6 & 0xFF = 1" -j DROP
iptables -A INPUT -p tcp --dport 80 -j NFQUEUE

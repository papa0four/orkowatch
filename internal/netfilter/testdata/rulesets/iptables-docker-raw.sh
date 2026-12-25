# The raw rule Docker adds for a container, which is for another address.
# protects nothing
iptables -t raw -A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP

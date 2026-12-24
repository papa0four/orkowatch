# Drops in the raw table, before the input hook.
iptables -t raw -A PREROUTING -p tcp --dport 22 -j ACCEPT
iptables -t raw -A PREROUTING ! -i lo -j DROP
ip6tables -t raw -A PREROUTING -p tcp --dport 22 -j ACCEPT
ip6tables -t raw -A PREROUTING ! -i lo -j DROP

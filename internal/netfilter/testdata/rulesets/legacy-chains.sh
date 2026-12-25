# needs iptables-legacy
# The older tables: jumps, goes to, and returns from chains.
iptables-legacy -N out
iptables-legacy -N deep
iptables-legacy -A deep -p tcp --dport 22 -j RETURN
iptables-legacy -A deep -j DROP
iptables-legacy -A out -g deep
iptables-legacy -A INPUT -i lo -j ACCEPT
iptables-legacy -A INPUT -j out
iptables-legacy -A INPUT -j ACCEPT
ip6tables-legacy -N out
ip6tables-legacy -N deep
ip6tables-legacy -A deep -p tcp --dport 22 -j RETURN
ip6tables-legacy -A deep -j DROP
ip6tables-legacy -A out -g deep
ip6tables-legacy -A INPUT -i lo -j ACCEPT
ip6tables-legacy -A INPUT -j out
ip6tables-legacy -A INPUT -j ACCEPT

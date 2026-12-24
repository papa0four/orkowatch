# Drops what the host did not ask for, stated as a negation.
iptables -A INPUT ! -i lo -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP
ip6tables -A INPUT ! -i lo -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP

# may be unclear
# Exempts some packets from tracking, and rejects those it has not seen.
iptables -t raw -A PREROUTING -m limit --limit 100/second -j CT --notrack
iptables -A INPUT -m state ! --state NEW -j REJECT
iptables -A INPUT -m conntrack --ctstate NEW,UNTRACKED -j ACCEPT

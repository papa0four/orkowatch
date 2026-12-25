# needs iptables-legacy
# The older tables: a ban list.
iptables-legacy -N f2b-sshd
iptables-legacy -A f2b-sshd -s 198.51.100.7 -j REJECT
iptables-legacy -A f2b-sshd -j RETURN
iptables-legacy -A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd

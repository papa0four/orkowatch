# The chain libvirt adds, which only accepts.
# protects nothing
iptables -N LIBVIRT_INP
iptables -A INPUT -j LIBVIRT_INP
iptables -A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 53 -j ACCEPT
iptables -A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 67 -j ACCEPT
ip6tables -N LIBVIRT_INP
ip6tables -A INPUT -j LIBVIRT_INP
ip6tables -A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 53 -j ACCEPT
ip6tables -A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 67 -j ACCEPT

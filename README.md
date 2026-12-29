# cACE
A project to debug and organize ACLs to make them readable and consistent
created as per the request of Prof. Mazen Alzyoud as a project for the Discrete Mathematics course
work in progress, updates will follow soon
user manual:
1- download then launch program1.exe
2-in cisco router cli run the command "show ip access list"
3-Enter ACL name into program1.exe
4-copy and paste every ACE from the desired ACL shown in cli into .exe
5-type "done" and hit enter
6-review and copy the CLI command output 
6- paste commands into cli and hit enter 

ex input:/*10 permit ip host 10.1.0.5 any
20 deny ip 10.1.0.0 0.0.0.15 any
30 permit ip 10.1.0.0 0.0.0.255 any
40 permit tcp host 10.2.0.10 eq 50000 host 172.16.2.20 eq 443
50 permit tcp 10.2.0.0 0.0.0.255 gt 1023 172.16.2.0 0.0.0.255 range 80 443
60 permit udp 10.3.0.0 0.0.0.255 lt 1024 any eq 53
70 permit udp 10.3.0.0 0.0.0.63 eq 53 any eq 53
80 permit ip 10.4.0.0 0.0.255.255 any
90 deny ip host 10.4.9.9 any
100 deny ip 10.4.0.0 0.3.255.255 10.5.0.0 0.0.0.255
110 permit icmp 10.6.0.0 0.0.0.15 any
120 permit tcp host 10.9.9.5 host 172.16.9.10 eq 22
130 deny ip any any
done

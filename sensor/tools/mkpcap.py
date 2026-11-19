from scapy.all import *
import random
pk=[]
cli,dns_srv,web="192.168.217.129","8.8.8.8","93.184.216.34"
cmac,gmac="00:0c:29:aa:bb:01","00:0c:29:aa:bb:02"
E=lambda: Ether(src=cmac,dst=gmac)
R=lambda: Ether(src=gmac,dst=cmac)
for i,name in enumerate(["example.com","ndr-lab-test.example.org","update.microsoft.com"]):
    sp=40000+i; qid=0x1000+i
    pk.append(E()/IP(src=cli,dst=dns_srv)/UDP(sport=sp,dport=53)/DNS(id=qid,rd=1,qd=DNSQR(qname=name)))
    pk.append(R()/IP(src=dns_srv,dst=cli)/UDP(sport=53,dport=sp)/DNS(id=qid,qr=1,ra=1,qd=DNSQR(qname=name),an=DNSRR(rrname=name,rdata="93.184.216.34",ttl=300)))
# HTTP session
sp=50123; c=1000; s=5000
req=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ndr-lab-test/1.0\r\nAccept: */*\r\n\r\n"
body=b"<html><body>NDR lab test page</body></html>\n"
resp=b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n"%len(body)+body
C=lambda **k: E()/IP(src=cli,dst=web)/TCP(sport=sp,dport=80,**k)
Sv=lambda **k: R()/IP(src=web,dst=cli)/TCP(sport=80,dport=sp,**k)
pk+= [C(flags="S",seq=c), Sv(flags="SA",seq=s,ack=c+1), C(flags="A",seq=c+1,ack=s+1),
      C(flags="PA",seq=c+1,ack=s+1)/req, Sv(flags="A",seq=s+1,ack=c+1+len(req)),
      Sv(flags="PA",seq=s+1,ack=c+1+len(req))/resp, C(flags="A",seq=c+1+len(req),ack=s+1+len(resp)),
      C(flags="FA",seq=c+1+len(req),ack=s+1+len(resp)), Sv(flags="FA",seq=s+1+len(resp),ack=c+2+len(req)),
      C(flags="A",seq=c+2+len(req),ack=s+2+len(resp))]
# SYN scan from WAN-like attacker to victim
for p in [21,22,23,25,80,139,443,445,3389,8080]:
    pk.append(Ether(src=gmac,dst=cmac)/IP(src="192.168.85.128",dst=cli)/TCP(sport=random.randint(30000,60000),dport=p,flags="S",seq=random.randint(0,2**31)))
t=time.time()
for i,p in enumerate(pk): p.time=t+i*0.01
wrpcap("/root/ndr-test.pcap",pk)
print(len(pk),"packets")

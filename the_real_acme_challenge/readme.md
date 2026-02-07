# paths:
/etc/opt/pdns_acme_records.json - for acme token  
/opt/pdns_acme_backend.py - for backend  
/etc/opt/redislabs/pdns.conf.d/pdns_acme_backend.conf - for pdns configuration extension  

# important
```bash
chmod +x /opt/pdns_acme_backend.py
chown redislabs: /opt/pdns_acme_backend.py /etc/opt/pdns_acme_records.json

cat << EOF > /etc/opt/redislabs/pdns.conf.d/pdns_acme_backend.conf
launch+=pipe:acme
pipe-acme-command=/opt/pdns_acme_backend.py
pipe-acme-abi-version=1
pipe-acme-regex=^_acme-challenge\.matan-p\.redis\.com\.?$
EOF

supervisorctl restart pdns_server
```

# for me
/*
HELO	1
Q	redis-14662.matan-p.redis.com.	IN	A	0	127.0.0.1

Q	_acme-challenge.matan-p.redis.com.	IN	TXT	0	127.0.0.1
Q	redis-14662.matan-p.redis.com.	IN	AAA	0	127.0.0.1
*/


/*
dig @localhost matan-p.redis.com
dig @localhost redis-14662.matan-p.redis.com
dig @localhost redis-14662.internal.matan-p.redis.com
dig @localhost _acme-challenge.matan-p.redis.com

sudo strace -f -s 4096 -e trace=read,write,sendto,recvfrom -p 481390
pid of pdns_ccs_backend.sock is 481390
*/

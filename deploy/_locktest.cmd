sudo docker exec $(sudo docker ps -qf name=redis) sh -c 'redis-cli -a EQ5U0amhqBUf3Vkvfy4sLNDUJi9w --no-auth-warning GET "audit:loginfail:user:redistest1"'

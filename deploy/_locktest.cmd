RP="${REDIS_PASSWORD:?missing REDIS_PASSWORD}"
sudo docker exec $(sudo docker ps -qf name=redis) sh -c 'redis-cli -a "$1" --no-auth-warning GET "audit:loginfail:user:redistest1"' _ "$RP"

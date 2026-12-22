# Linux Monitor

一个可以 Docker 化启动的轻量 Linux 服务器监控面板。它通过只读挂载宿主机的 `/proc` 和 `/var/log`，在网页里展示监听端口、对应进程、负载、内存、高内存进程、日志预览，并提供一个收件箱 API 接收外部脚本上报的执行结果。

现在也会读取 Docker Engine，展示容器列表、容器状态、镜像、端口映射和容器日志。

端口流量会在监控启动后实时累计：目标端口命中算“进来”，源端口命中算“出去”，TCP RST 和 ICMP unreachable 算“错误”。

## 启动

```bash
docker compose up -d --build
```

默认使用 `network_mode: host`，启动后访问：

```text
http://服务器IP:8080
```

建议在正式暴露前设置访问 Token：

```bash
MONITOR_TOKEN=你的长随机字符串 docker compose up -d --build
```

或者把 `docker-compose.yml` 里的 `MONITOR_TOKEN` 注释打开并改成自己的值。网页右上角输入同一个 Token 后保存。

如果页面提示 Docker 不可用，先查 Docker socket 的 group id：

```bash
stat -c '%g' /var/run/docker.sock
```

然后带上这个值启动：

```bash
DOCKER_GID=$(stat -c '%g' /var/run/docker.sock) docker compose up -d --build
```

## 接收上报结果

任意脚本可以把执行结果 POST 到面板：

```bash
curl -X POST "http://服务器IP:8080/api/events" \
  -H "Authorization: Bearer 你的长随机字符串" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "backup-job",
    "kind": "command-result",
    "status": "ok",
    "message": "backup finished",
    "duration_ms": 1532
  }'
```

这些记录会持久化到 Docker volume `monitor-data` 中，并显示在“最近上报”区域。

## 能看到什么

- 当前监听中的 TCP/UDP 端口
- 端口对应 PID 和进程命令行
- 服务器 load average 和内存使用
- 高内存进程
- Docker 容器、镜像、运行状态、端口映射
- Docker 容器日志尾部预览
- 每个监听端口的入站包/字节、出站包/字节、错误计数
- `/var/log` 下的日志文件尾部预览
- 外部脚本、任务、服务 POST 过来的执行结果

## 注意

容器内查看宿主机状态依赖这些只读挂载：

```yaml
volumes:
  - /proc:/host/proc:ro
  - /var/log:/host/var/log:ro
  - /var/run/docker.sock:/var/run/docker.sock:ro
```

如果服务器启用了更严格的容器隔离策略，某些进程的命令行或 fd 可能不可读，页面会保留端口信息并把进程标为 `unknown`。

注意：Docker socket 即使以只读方式挂载，也仍然是高权限接口。请务必设置 `MONITOR_TOKEN`，并优先放在内网或反向代理认证后面。

## 端口进程显示 unknown

如果监听端口能看到，但进程都是 `unknown`，通常是容器没有权限读取宿主机 `/proc/<pid>/fd`。当前 `docker-compose.yml` 已经加了：

```yaml
network_mode: host
pid: host
user: "0:0"
cap_add:
  - SYS_PTRACE
  - DAC_READ_SEARCH
  - NET_RAW
```

改完后重建启动：

```bash
docker compose up -d --build
```

## 端口流量没有数据

端口流量依赖 Linux raw socket 抓包，所以需要：

```yaml
network_mode: host
cap_add:
  - NET_RAW
```

统计从监控容器启动后开始累计，不包含启动前的历史流量。如果页面显示抓包不可用，通常是容器运行时或宿主机安全策略禁止 `AF_PACKET` raw socket。

## 许可证

本项目的原创内容采用 [MITNC-1.0](LICENSE)（MIT + NO CLAUDE）许可。除第 2 条所列的 Anthropic、其关联实体及相关主体外，其他用户可依许可条款使用、修改、分发和商用。第三方内容保留各自的许可。

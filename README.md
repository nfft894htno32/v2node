# v2node
A v2board backend base on moddified xray-core.
一个基于修改版xray内核的V2board节点服务端。

**注意： 本项目需要搭配[修改版V2board](https://github.com/wyx2685/v2board)**

## 软件安装

### 一键安装

```bash
wget -N https://raw.githubusercontent.com/nfft894htno32/v2node/main/script/install.sh && bash install.sh
```

### 一键原子升级（适合 128MB/256MB 低内存与生产落地节点，自动备份并保留配置）

```bash
curl -fsSL https://raw.githubusercontent.com/nfft894htno32/v2node/main/script/upgrade.sh | sh
```

## 构建
``` bash
GOEXPERIMENT=jsonv2 go build -v -o build_assets/v2node -trimpath -ldflags "-X 'github.com/wyx2685/v2node/cmd.version=$version' -s -w -buildid="
```

## Stars 增长记录

[![Stargazers over time](https://starchart.cc/nfft894htno32/v2node.svg?variant=adaptive)](https://starchart.cc/nfft894htno32/v2node)

/**
 * FlClash / Mihomo 精简隐私与 AI 专属覆写脚本 (v1.0)
 *
 * 设计目标：
 * 1. 极简策略组：仅保留「代理出口 / AI 专用 / 流媒体与社媒 / WebRTC 防泄漏 / 自动测速」+ 按需动态地区组
 * 2. 高强度 AI 支持：GPT / Claude / Gemini / Grok / Perplexity 独立分流，自动剔除香港节点
 * 3. 隐私与防泄漏：Fake-IP + respect-rules 防 DNS 泄漏、DNS+规则双层去广告、阻断 QUIC 与 WebRTC STUN
 * 4. 适配 Sub-Store：自动过滤到期/流量等信息节点，保留单节点直选（方便锁死自建干净节点）
 *
 * FlClash 导入后建议检查：
 * - 设置 → 覆写 DNS / 追加系统 DNS 请保持【关闭】，避免覆盖脚本内的防泄漏 DNS 架构
 * - 出站模式选择【规则 (Rule)】
 */

const main = (config) => {
  // ================================================================
  // 1. 基础与隐私网络参数
  // ================================================================
  config["mode"] = "rule";
  config["ipv6"] = false; // 关闭 IPv6，防止 IPv4/IPv6 出口不一致及 IPv6 DNS 泄漏
  config["allow-lan"] = false;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";
  config["log-level"] = "warning";
  config["keep-alive-interval"] = 30;
  config["keep-alive-idle"] = 60;
  config["disable-keep-alive"] = false;

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true,
  };

  // ================================================================
  // 2. 防泄漏 DNS 架构（Fake-IP + respect-rules）
  // ================================================================
  const cnDns = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query",
  ];
  const globalDns = [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
  ];

  config["dns"] = {
    "enable": true,
    "listen": "0.0.0.0:1053", // Android 非 root 环境避开 53 端口权限冲突
    "ipv6": false,
    "prefer-h3": false,
    "cache-algorithm": "arc",
    "use-hosts": false,
    "use-system-hosts": false,
    "respect-rules": true, // DNS 请求本身遵循路由规则：海外 DoH 走代理，国内 DoH 直连
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": [
      "rule-set:private",
      "rule-set:cn",
      "+.lan",
      "+.local",
      "+.localhost",
      "+.home.arpa",
      "time.*.com",
      "time.*.gov",
      "pool.ntp.org",
      "+.ntp.org.cn",
      "connectivitycheck.gstatic.com",
      "connectivitycheck.android.com",
      "captive.apple.com",
      "www.msftconnecttest.com",
      "www.msftncsi.com",
      "+.push.apple.com",
    ],
    // 用于引导解析 DoH 域名
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    // 专用于解析代理节点自身域名（respect-rules 开启时必填，防止鸡生蛋死循环）
    "proxy-server-nameserver": cnDns,
    // 专用于 DIRECT 出站重解析
    "direct-nameserver": cnDns,
    "direct-nameserver-follow-policy": false,
    // 分流解析策略：广告直接空响应，国内与私有走国内 DoH
    "nameserver-policy": {
      "rule-set:ads": "rcode://success",
      "rule-set:private": cnDns,
      "rule-set:cn": cnDns,
    },
    // 默认未命中（海外域名）：全部走海外加密 DoH，且经代理出站，杜绝 ISP DNS 泄漏
    "nameserver": globalDns,
  };

  // ================================================================
  // 3. TUN 与域名嗅探（Sniffer）
  // ================================================================
  config["tun"] = {
    "enable": true,
    "stack": "gvisor",
    "dns-hijack": ["any:53", "tcp://any:53"],
    "auto-route": true,
    "auto-detect-interface": true,
    "strict-route": true,
    "endpoint-independent-nat": true,
    "disable-icmp-forwarding": true,
  };

  config["sniffer"] = {
    "enable": true,
    "parse-pure-ip": true,
    "force-dns-mapping": true,
    "override-destination": true,
    "sniff": {
      "HTTP": { "ports": [80, "8080-8880"] },
      "TLS": { "ports": [443, 8443] },
      "QUIC": { "ports": [443, 8443] },
    },
    "skip-domain": [
      "+.push.apple.com",
      "Mijia Cloud",
      "+.mijia.cloud",
      "dlg.io.mi.com",
    ],
  };

  // ================================================================
  // 4. 读取并清洗节点（兼容 Sub-Store / 机场订阅）
  // ================================================================
  const infoNodeRegex =
    /剩余|流量|到期|过期|套餐|官网|重置|网址|失联|公告|客服|群组|邀请|返利|测试|expire|traffic|reset/i;

  const rawProxies = Array.isArray(config["proxies"]) ? config["proxies"] : [];
  const validNodes = [];

  rawProxies.forEach((p) => {
    if (!p || !p.name) return;
    const name = String(p.name);
    if (infoNodeRegex.test(name)) return;
    validNodes.push(name);
  });

  // 兜底：如果全部被过滤或通过 proxy-providers 注入，保留原列表或 DIRECT
  const allNodes =
    validNodes.length > 0
      ? validNodes
      : rawProxies.filter((p) => p && p.name).map((p) => String(p.name));

  // 地区识别规则（精简为常用 6 大区 + 其他）
  const regionDefs = [
    {
      name: "🇺🇸 美国",
      regex: /🇺🇸|美国|美國|\bUS\b|\bUSA\b|United\s*States|America|LAX|SFO|SJC|SEA|JFK|ORD|DFW|Los\s*Angeles|San\s*Jose|Seattle|New\s*York|Silicon/i,
      aiAllowed: true,
    },
    {
      name: "🇯🇵 日本",
      regex: /🇯🇵|日本|\bJP\b|Japan|Tokyo|Osaka|NRT|HND|KIX/i,
      aiAllowed: true,
    },
    {
      name: "🇸🇬 新加坡",
      regex: /🇸🇬|新加坡|狮城|獅城|\bSG\b|Singapore|SIN/i,
      aiAllowed: true,
    },
    {
      name: "🇹🇼 台湾",
      regex: /🇹🇼|台湾|台灣|\bTW\b|Taiwan|Taipei|TPE/i,
      aiAllowed: true,
    },
    {
      name: "🇪🇺 欧洲",
      regex: /🇬🇧|🇩🇪|🇳🇱|🇫🇷|🇮🇪|🇨🇭|🇸🇪|🇫🇮|🇪🇺|英国|英國|德国|德國|荷兰|荷蘭|法国|法國|欧洲|歐洲|\bUK\b|\bGB\b|\bDE\b|\bNL\b|\bFR\b|\bEU\b|London|Frankfurt|Amsterdam|Paris/i,
      aiAllowed: true,
    },
    {
      name: "🇭🇰 香港",
      regex: /🇭🇰|香港|\bHK\b|HKG|Hong\s*Kong|HongKong/i,
      aiAllowed: false, // GPT / Claude / Gemini 均限制香港 IP
    },
  ];

  const regionBuckets = {};
  regionDefs.forEach((r) => {
    regionBuckets[r.name] = [];
  });
  regionBuckets["🌐 其他"] = [];

  const aiNodes = [];

  allNodes.forEach((nodeName) => {
    let matched = false;
    for (let i = 0; i < regionDefs.length; i++) {
      if (regionDefs[i].regex.test(nodeName)) {
        regionBuckets[regionDefs[i].name].push(nodeName);
        if (regionDefs[i].aiAllowed) {
          aiNodes.push(nodeName);
        }
        matched = true;
        break;
      }
    }
    if (!matched) {
      regionBuckets["🌐 其他"].push(nodeName);
      aiNodes.push(nodeName);
    }
  });

  // ================================================================
  // 5. 构建极简策略组
  // ================================================================
  const urlTestBase = {
    "type": "url-test",
    "url": "https://www.gstatic.com/generate_204",
    "interval": 600, // 手机端 10 分钟测一次，降低后台耗电
    "timeout": 5000,
    "tolerance": 80,
    "lazy": true,
    "max-failed-times": 3,
    "expected-status": 204,
  };

  // 动态地区测速组（仅生成有节点的地区）
  const regionGroups = [];
  const allRegionGroupNames = [];
  const aiRegionGroupNames = [];

  regionDefs.forEach((r) => {
    const nodes = regionBuckets[r.name];
    if (nodes.length > 0) {
      regionGroups.push(
        Object.assign({ "name": r.name, "proxies": nodes }, urlTestBase)
      );
      allRegionGroupNames.push(r.name);
      if (r.aiAllowed) {
        aiRegionGroupNames.push(r.name);
      }
    }
  });

  if (regionBuckets["🌐 其他"].length > 0) {
    regionGroups.push(
      Object.assign(
        { "name": "🌐 其他", "proxies": regionBuckets["🌐 其他"] },
        urlTestBase
      )
    );
    allRegionGroupNames.push("🌐 其他");
    aiRegionGroupNames.push("🌐 其他");
  }

  const safeAllNodes = allNodes.length > 0 ? allNodes : ["DIRECT"];
  const safeAiNodes = aiNodes.length > 0 ? aiNodes : safeAllNodes;

  // 全量自动测速
  const autoAllGroup = Object.assign(
    { "name": "⚡ 自动测速", "proxies": safeAllNodes },
    urlTestBase
  );

  // AI 专用自动测速（排除香港节点）
  const autoAiGroup = Object.assign(
    { "name": "🤖 AI 自动", "proxies": safeAiNodes },
    urlTestBase
  );

  // 主出口：自动测速 + 地区组 + 单节点直选
  const mainProxyGroup = {
    "name": "🚀 代理出口",
    "type": "select",
    "proxies": ["⚡ 自动测速"]
      .concat(allRegionGroupNames)
      .concat(safeAllNodes),
  };

  // AI 专用：优先非港自动测速 + 非港地区组 + 非港单节点直选（方便锁定自建家宽/干净落地）
  const aiGroup = {
    "name": "🤖 AI 专用",
    "type": "select",
    "proxies": ["🤖 AI 自动"]
      .concat(aiRegionGroupNames)
      .concat(safeAiNodes),
  };

  // 流媒体与社媒（X / Instagram / YouTube / Netflix / TikTok / Telegram）
  const mediaGroup = {
    "name": "🎬 流媒体与社媒",
    "type": "select",
    "proxies": ["🚀 代理出口", "⚡ 自动测速"]
      .concat(allRegionGroupNames)
      .concat(safeAllNodes),
  };

  // WebRTC / STUN 防泄漏开关（默认直接阻断，若语音通话受影响可一键切代理）
  const webrtcGroup = {
    "name": "🛡️ WebRTC 防泄漏",
    "type": "select",
    "proxies": ["REJECT", "🚀 代理出口", "DIRECT"],
  };

  config["proxy-groups"] = [
    mainProxyGroup,
    aiGroup,
    mediaGroup,
    webrtcGroup,
    autoAllGroup,
    autoAiGroup,
  ].concat(regionGroups);

  // ================================================================
  // 6. 轻量高速规则集（MetaCubeX 官方 .mrs 二进制格式）
  // ================================================================
  const mrsBase =
    "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/";

  const makeMrsProvider = (subPath, behavior) => ({
    "type": "http",
    "behavior": behavior,
    "format": "mrs",
    "url": mrsBase + subPath,
    "path": "./ruleset/" + subPath.replace(/\//g, "_"),
    "interval": 86400,
  });

  config["rule-providers"] = {
    "ads": makeMrsProvider("geosite/category-ads-all.mrs", "domain"),
    "ai": makeMrsProvider("geosite/category-ai-!cn.mrs", "domain"),
    "youtube": makeMrsProvider("geosite/youtube.mrs", "domain"),
    "twitter": makeMrsProvider("geosite/twitter.mrs", "domain"),
    "twitter_ip": makeMrsProvider("geoip/twitter.mrs", "ipcidr"),
    "tiktok": makeMrsProvider("geosite/tiktok.mrs", "domain"),
    "telegram": makeMrsProvider("geosite/telegram.mrs", "domain"),
    "telegram_ip": makeMrsProvider("geoip/telegram.mrs", "ipcidr"),
    "private": makeMrsProvider("geosite/private.mrs", "domain"),
    "private_ip": makeMrsProvider("geoip/private.mrs", "ipcidr"),
    "cn": makeMrsProvider("geosite/cn.mrs", "domain"),
    "cn_ip": makeMrsProvider("geoip/cn.mrs", "ipcidr"),
    "geolocation_not_cn": makeMrsProvider(
      "geosite/geolocation-!cn.mrs",
      "domain"
    ),
  };

  // ================================================================
  // 7. 分流规则（顺序敏感：隐私拦截 → AI → 流媒体/社媒 → 局域网/国内 → 兜底）
  // ================================================================
  config["rules"] = [
    // --- 隐私、去广告、防 QUIC 绕过与 WebRTC STUN 泄漏 ---
    "RULE-SET,ads,REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", // 拦截 QUIC，强制回落 TCP 走代理防泄漏
    "AND,((NETWORK,UDP),(DST-PORT,3478)),🛡️ WebRTC 防泄漏",
    "AND,((NETWORK,UDP),(DST-PORT,5349)),🛡️ WebRTC 防泄漏",
    "DOMAIN-KEYWORD,stun,🛡️ WebRTC 防泄漏",

    // --- 局域网直连 ---
    "RULE-SET,private,DIRECT",
    "RULE-SET,private_ip,DIRECT,no-resolve",

    // --- AI 专用（GPT / Claude / Gemini / Grok / Perplexity 等）---
    "DOMAIN-SUFFIX,openai.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,chatgpt.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,oaistatic.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,oaiusercontent.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,anthropic.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,claude.ai,🤖 AI 专用",
    "DOMAIN-SUFFIX,claude.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,gemini.google.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,aistudio.google.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,makersuite.google.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,notebooklm.google.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,grok.com,🤖 AI 专用",
    "DOMAIN-SUFFIX,x.ai,🤖 AI 专用",
    "DOMAIN-SUFFIX,perplexity.ai,🤖 AI 专用",
    "RULE-SET,ai,🤖 AI 专用",

    // --- 境外流媒体与社媒（X / Instagram / YouTube / Netflix / Disney+ / TikTok / Telegram）---
    "DOMAIN-SUFFIX,x.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,twitter.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,twimg.com,🎬 流媒体与社媒",
    "RULE-SET,twitter,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,instagram.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,cdninstagram.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,ig.me,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,fbcdn.net,🎬 流媒体与社媒",
    "RULE-SET,youtube,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,netflix.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,nflxvideo.net,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,nflximg.net,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,nflxext.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,disneyplus.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,bamgrid.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,spotify.com,🎬 流媒体与社媒",
    "DOMAIN-SUFFIX,scdn.co,🎬 流媒体与社媒",
    "RULE-SET,tiktok,🎬 流媒体与社媒",
    "RULE-SET,telegram,🎬 流媒体与社媒",

    // --- 其他海外域名 ---
    "RULE-SET,geolocation_not_cn,🚀 代理出口",

    // --- 国内直连 ---
    "RULE-SET,cn,DIRECT",

    // --- IP 级补充（no-resolve 避免不必要的本地 DNS 解析）---
    "RULE-SET,twitter_ip,🎬 流媒体与社媒,no-resolve",
    "RULE-SET,telegram_ip,🎬 流媒体与社媒,no-resolve",
    "RULE-SET,cn_ip,DIRECT,no-resolve",

    // --- 最终兜底：全部走代理 ---
    "MATCH,🚀 代理出口",
  ];

  return config;
};

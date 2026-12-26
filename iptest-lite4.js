const IPPURE_URL = "https://my.ippure.com/v1/info";
const IPV4_API = "http://ip-api.com/json?lang=zh-CN";
 
// 从环境参数获取节点名
const nodeName = $environment.params.node;
const maskIP = $persistentStore.read("MaskIP") === "true";
const abuseKey = ($persistentStore.read("AbuseIPDBKey") || "").trim();

// 掩码函数
function maskIpAddress(ip) {
  if (!maskIP || !ip) return ip;
  // 处理 IPv4
  const parts = String(ip).split(".");
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  // 处理 IPv6
  if (ip.includes(":")) {
    const v6parts = ip.split(":");
    if (v6parts.length >= 4) {
      return `${v6parts.slice(0, 4).join(":")}:*`;
    }
  }
  return ip;
}

function httpGet(url, headers = {}) {
  return new Promise((resolve, reject) => {
    $httpClient.get({ url, node: nodeName, headers }, (err, resp, data) => {
      if (err) return reject(err);
      if (!data) return reject(new Error("empty response"));
      resolve({ resp, data });
    });
  });
}

function safeJsonParse(s) {
  try {
    return JSON.parse(s);
  } catch (_) {
    return null;
  }
}

function toInt(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? Math.round(n) : null;
}

function severityMeta(sev) {
  if (sev >= 4) return { icon: "xmark.octagon.fill", color: "#8E0000" };
  if (sev >= 3) return { icon: "exclamationmark.triangle.fill", color: "#FF3B30" };
  if (sev >= 2) return { icon: "exclamationmark.circle.fill", color: "#FF9500" };
  if (sev >= 1) return { icon: "exclamationmark.circle", color: "#FFCC00" };
  return { icon: "checkmark.seal.fill", color: "#34C759" };
}

function gradeIppure(score) {
  const s = toInt(score);
  if (s === null) return { sev: -1, text: null };
  if (s >= 80) return { sev: 4, text: `IPPure：🛑 极高风险 (${s})` };
  if (s >= 70) return { sev: 3, text: `IPPure：⚠️ 高风险 (${s})` };
  if (s >= 40) return { sev: 1, text: `IPPure：🔶 中等风险 (${s})` };
  return { sev: 0, text: `IPPure：✅ 低风险 (${s})` };
}

// IP2Location.io
function parseIp2locationIo(data) {
  if (!data) return {
    usageType: null, fraudScore: null, isProxy: false, proxyType: "-", threat: "-",
    country: null, countryCode: null, city: null, asn: null, asOrg: null
  };
  const usageType = data.as_usage_type || null;
  const fraudScore = data.fraud_score ?? null;
  const isProxy = data.is_proxy || false;
  const proxyType = data.proxy_type || "-";
  const threat = data.threat || "-";
  const country = data.country || null;
  const countryCode = data.country_code || null;
  const city = data.city || null;
  const asn = data.asn || null;
  const asOrg = data.as_org || null;
  return { usageType, fraudScore, isProxy, proxyType, threat, country, countryCode, city, asn, asOrg };
}

function gradeIp2locationIo(fraudScore) {
  const s = toInt(fraudScore);
  if (s === null) return { sev: -1, text: null };
  if (s >= 66) return { sev: 3, text: `IP2Location.io：⚠️ 高风险 (${s})` };
  if (s >= 33) return { sev: 1, text: `IP2Location.io：🔶 中风险 (${s})` };
  return { sev: 0, text: `IP2Location.io：✅ 低风险 (${s})` };
}

function ip2locationHostingText(usageType) {
  const source = "（来源:IP2Location）";
  if (!usageType) return `IP类型：未知${source}`;

  // 类型映射表
  const typeMap = {
    "DCH": "🏢 数据中心/服务器",
    "WEB": "🏢 数据中心/服务器",
    "SES": "🏢 数据中心/服务器",
    "CDN": "🌐 CDN",
    "MOB": "📱 蜂窝移动网络",
    "ISP": "🏠 家庭宽带",
    "COM": "🏬 商业宽带",
    "EDU": "🎓 教育网络",
    "GOV": "🏛️ 政府网络",
    "MIL": "🎖️ 军用网络",
    "ORG": "🏢 组织机构",
    "RES": "🏠 住宅网络",
  };

  // 按 / 分割，支持 ISP/MOB 等复合类型
  const parts = String(usageType).toUpperCase().split("/");
  const descriptions = [];

  for (const part of parts) {
    const desc = typeMap[part];
    if (desc && !descriptions.includes(desc)) {
      descriptions.push(desc);
    }
  }

  if (descriptions.length === 0) {
    return `IP类型：❓ ${usageType} ${source}`;
  }

  return `IP类型：${descriptions.join(" / ")} (${usageType}) ${source}`;
}

// 判断 IP 类型是否有风险（数据中心/商业等）
function isRiskyUsageType(usageType) {
  if (!usageType) return false;
  const riskyTypes = ["DCH", "WEB", "SES", "COM", "CDN"];
  const parts = String(usageType).toUpperCase().split("/");
  return parts.some(part => riskyTypes.includes(part));
}

// Scamalytics
function gradeScamalytics(html) {
  if (!html) return { sev: -1, text: null };
  const scoreMatch = html.match(/Fraud\s*Score[:\s]*(\d+)/i)
    || html.match(/class="score"[^>]*>(\d+)/i)
    || html.match(/"score"\s*:\s*(\d+)/i);
  if (!scoreMatch) return { sev: -1, text: null };

  const s = toInt(scoreMatch[1]);
  if (s === null) return { sev: -1, text: null };
  if (s >= 90) return { sev: 4, text: `Scamalytics：🛑 极高风险 (${s})` };
  if (s >= 60) return { sev: 3, text: `Scamalytics：⚠️ 高风险 (${s})` };
  if (s >= 20) return { sev: 1, text: `Scamalytics：🔶 中风险 (${s})` };
  return { sev: 0, text: `Scamalytics：✅ 低风险 (${s})` };
}

function flagEmoji(code) {
  if (!code) return "";
  let c = String(code).toUpperCase();
  if (c === "TW") c = "CN";
  if (c.length !== 2) return "";
  return String.fromCodePoint(...c.split("").map((x) => 127397 + x.charCodeAt(0)));
}

async function fetchScamalyticsHtml(ip) {
  const { data } = await httpGet(`https://scamalytics.com/ip/${encodeURIComponent(ip)}`);
  return String(data);
}

async function fetchIp2locationIo(ip) {
  const { data } = await httpGet(`https://www.ip2location.io/${encodeURIComponent(ip)}`);
  const html = String(data);

  // Usage Type
  let usageMatch = html.match(/Usage\s*Type<\/label>\s*<p[^>]*>\s*\(([A-Z]+)\)/i);
  if (!usageMatch) {
    usageMatch = html.match(/Usage\s*Type<\/label>\s*<p[^>]*>\s*([A-Z]+(?:\/[A-Z]+)?)\s*</i);
  }
  const usageType = usageMatch ? usageMatch[1] : null;

  const fraudMatch = html.match(/Fraud\s*Score<\/label>\s*<p[^>]*>\s*(\d+)/i);
  const fraudScore = fraudMatch ? toInt(fraudMatch[1]) : null;

  const proxyMatch = html.match(/>Proxy<\/label>\s*<p[^>]*>[^<]*<i[^>]*><\/i>\s*(Yes|No)/i);
  const isProxy = proxyMatch ? proxyMatch[1].toLowerCase() === "yes" : false;

  const proxyTypeMatch = html.match(/Proxy\s*Type<\/label>\s*<p[^>]*>\s*([^<]+)/i);
  const proxyType = proxyTypeMatch ? proxyTypeMatch[1].trim() : "-";

  const threatMatch = html.match(/>Threat<\/label>\s*<p[^>]*>\s*([^<]+)/i);
  const threat = threatMatch ? threatMatch[1].trim() : "-";

  // Country: >Country</label> ... <a ...>United States of America (US)</a>
  const countryMatch = html.match(/>Country<\/label>[\s\S]{0,300}?<a[^>]*>([^(<]+)\(([A-Z]{2})\)<\/a>/i);
  const country = countryMatch ? countryMatch[1].trim() : null;
  const countryCode = countryMatch ? countryMatch[2].trim() : null;

  // City: >City</label> <p class="ip-result">Los Angeles</p>
  const cityMatch = html.match(/>City<\/label>\s*<p[^>]*>([^<]+)<\/p>/i);
  const city = cityMatch ? cityMatch[1].trim() : null;

  // ASN: >ASN</label> ... <a ...>25820</a>
  const asnMatch = html.match(/>ASN<\/label>[\s\S]{0,300}?<a[^>]*>(\d+)<\/a>/i);
  const asn = asnMatch ? asnMatch[1].trim() : null;

  // AS (组织名): >AS</label> ... <a ...>IT7 Networks Inc</a>
  const asOrgMatch = html.match(/>AS<\/label>[\s\S]{0,300}?<a[^>]*>([^<]+)<\/a>/i);
  const asOrg = asOrgMatch ? asOrgMatch[1].trim() : null;

  return {
    as_usage_type: usageType,
    fraud_score: fraudScore,
    is_proxy: isProxy,
    proxy_type: proxyType,
    threat: threat,
    country,
    country_code: countryCode,
    city,
    asn,
    as_org: asOrg
  };
}


// AbuseIPDB 滥用举报记录（需在插件设置填自己的 API key，没填就不显示）
async function fetchAbuseIPDB(ip) {
  if (!abuseKey) return null;
  const { data } = await httpGet(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
    { "Key": abuseKey, "Accept": "application/json" }
  );
  const j = safeJsonParse(data);
  return j && j.data ? j.data : null;
}

function gradeAbuseIPDB(d) {
  if (!d) return { sev: -1, text: null };
  const conf = toInt(d.abuseConfidenceScore);
  const reports = toInt(d.totalReports) ?? 0;
  if (conf === null) return { sev: -1, text: null };
  let last = "";
  if (d.lastReportedAt) last = `，最近 ${String(d.lastReportedAt).slice(0, 10)}`;
  const detail = `举报 ${reports} 次${last}`;
  if (conf >= 75) return { sev: 4, text: `AbuseIPDB：🛑 高置信滥用 (${conf}) ${detail}` };
  if (conf >= 25) return { sev: 2, text: `AbuseIPDB：⚠️ 有滥用记录 (${conf}) ${detail}` };
  if (reports > 0) return { sev: 1, text: `AbuseIPDB：🔶 少量举报 (${conf}) ${detail}` };
  return { sev: 0, text: `AbuseIPDB：✅ 无举报记录 (0)` };
}

// ========== 主逻辑 ==========
// 多源评分只保留 IPPure / IP2Location.io / Scamalytics 三项；
// 哪项测不出来就不显示，不留占位。

(async () => {
  let ip = null;
  let ippureFraudScore = null;

  // IPPure 直接按节点出口返回，先拿它，顺便可作出口 IP 兜底
  try {
    const { data } = await httpGet(IPPURE_URL);
    const base = safeJsonParse(data);
    if (base) {
      ippureFraudScore = base.fraudScore;
      if (base.ip) ip = base.ip;
    }
  } catch (_) { }

  try {
    const { data: ipv4Data } = await httpGet(IPV4_API);
    const ipv4Json = safeJsonParse(ipv4Data);
    const v4 = ipv4Json?.query || ipv4Json?.ip || String(ipv4Data || "").trim();
    if (v4) ip = v4;
  } catch (_) { }

  if (!ip) {
    $done({ title: "IP 纯净度", content: "获取出口 IP 失败", icon: "exclamationmark.triangle.fill" });
    return;
  }

  const [ip2locRes, scamRes, abuseRes] = await Promise.allSettled([
    fetchIp2locationIo(ip),
    fetchScamalyticsHtml(ip),
    fetchAbuseIPDB(ip),
  ]);
  const ip2loc = parseIp2locationIo(ip2locRes.status === "fulfilled" ? ip2locRes.value : null);
  const scamHtml = scamRes.status === "fulfilled" ? scamRes.value : null;
  const hostingLine = ip2locationHostingText(ip2loc.usageType);

  const countryCode = ip2loc.countryCode || "";
  const country = ip2loc.country || "";
  const city = ip2loc.city || "";
  const flag = flagEmoji(countryCode);
  const asnText = ip2loc.asn ? `AS${ip2loc.asn} ${ip2loc.asOrg || ""}`.trim() : "-";

  const grades = [
    gradeIppure(ippureFraudScore),
    gradeIp2locationIo(ip2loc.fraudScore),
    gradeScamalytics(scamHtml),
    gradeAbuseIPDB(abuseRes.status === "fulfilled" ? abuseRes.value : null),
  ].filter((g) => g.text);

  const maxSev = grades.reduce((m, g) => Math.max(m, g.sev ?? 0), 0);
  const meta = severityMeta(maxSev);

  const factorParts = [];
  const ip2locProxyItems = [];
  if (ip2loc.isProxy) ip2locProxyItems.push("Proxy");
  if (ip2loc.proxyType && ip2loc.proxyType !== "-") {
    const typeMap = { "VPN": "VPN", "TOR": "Tor", "DCH": "数据中心代理", "PUB": "公共代理", "WEB": "Web代理", "RES": "住宅代理" };
    ip2locProxyItems.push(typeMap[ip2loc.proxyType.toUpperCase()] || ip2loc.proxyType);
  }
  if (ip2loc.threat && ip2loc.threat !== "-") {
    ip2locProxyItems.push(`威胁:${ip2loc.threat}`);
  }
  if (ip2locProxyItems.length) {
    factorParts.push(`IP2Location 检测类型：${ip2locProxyItems.join("/")}`);
  } else if (ip2loc.usageType && isRiskyUsageType(ip2loc.usageType)) {
    const usageDesc = {
      "DCH": "数据中心", "WEB": "Web托管", "SES": "搜索引擎",
      "COM": "商业宽带", "CDN": "CDN"
    };
    const usage = String(ip2loc.usageType).toUpperCase();
    factorParts.push(`IP2Location 检测类型：${usageDesc[usage] || usage} (${ip2loc.usageType})`);
  }

  const riskLines = grades.map((g) => g.text).filter(Boolean);

  // 构建 HTML 输出
  let html = `<p style="text-align: center; font-family: -apple-system; font-size: large; font-weight: thin">`;
  html += `<b><font color=#6959CD>IP</font> : </b><font color=>${maskIpAddress(ip)}</font></br>`;
  html += `<b><font color=#6959CD>ASN</font> : </b><font color=>${asnText}</font></br>`;
  html += `<b><font color=#6959CD>位置</font> : </b><font color=>${flag} ${country} ${city}</font></br>`;
  html += `<b><font color=#6959CD>类型</font> : </b><font color=>${hostingLine.replace("IP类型：", "")}</font></br>`;

  // 多源评分
  html += `</br><b><font color=#FF6347>—— 多源评分 ——</font></b></br>`;
  for (const line of riskLines) {
    const [name, ...rest] = line.split("：");
    const result = rest.join("：");
    html += `<b>${name}</b>：${result}</br>`;
  }

  // IP类型风险
  if (factorParts.length) {
    html += `</br><b><font color=#FF6347>—— IP类型风险 ——</font></b></br>`;
    for (const factor of factorParts) {
      const [fname, ...frest] = factor.split("：");
      const fresult = frest.join("：");
      html += `<b>${fname}</b>：${fresult}</br>`;
    }
  }

  html += `</br><font color=#6959CD><b>节点</b> ➟ ${nodeName || "-"}</font>`;
  html += `</p>`;

  $done({
    title: "节点 IP 风险汇总",
    htmlMessage: html,
    icon: meta.icon,
    "title-color": meta.color,
  });
})().catch((e) => {
  const errHtml = `<p style="text-align: center; font-family: -apple-system; font-size: large; font-weight: bold;">` +
    `</br></br>🔴 请求失败：${String(e && e.message ? e.message : e)}</p>`;
  $done({
    title: "IP 纯净度",
    htmlMessage: errHtml,
    icon: "network.slash",
  });
});

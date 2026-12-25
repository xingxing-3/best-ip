// 节点纯净度检测 - 星星自写
function get(url, cb) { $httpClient.get({ url, timeout: 10000, headers: { "User-Agent": "Mozilla/5.0" } }, (err, resp, data) => { cb(err, resp ? resp.status : 0, data || ""); }); }
get("https://ipwho.is/", (err, status, data) => {
  let raw = {}; try { raw = JSON.parse(data); } catch (e) {}
  const ip = raw.ip || ""; const isp = (raw.connection && raw.connection.isp) || ""; const asn = raw.connection && raw.connection.asn;
  const place = [raw.country, raw.region, raw.city].filter(Boolean).join(" / ");
  if (!ip) { $notification.post("节点纯净度", "获取出口IP失败", "请检查节点连接"); $done({}); return; }
  get("https://api.ip2location.io/?ip=" + ip, (e2, s2, d2) => {
    let r = {}; try { r = JSON.parse(d2); } catch (e) {}
    const fraud = (r.fraud_score !== undefined && r.fraud_score !== null) ? r.fraud_score : "免费接口未返回";
    const usage = r.usage_type || (r.is_proxy ? "Proxy" : "");
    let type = "未知"; if (/DCH|CDN|SES/i.test(usage)) type = "机房/CDN"; else if (/ISP|MOB|RES/i.test(usage)) type = "家宽/住宅倾向";
    const level = typeof fraud === "number" ? (fraud <= 25 ? "低风险" : fraud <= 50 ? "中风险" : "高风险") : "";
    const lines = ["出口IP: " + ip, "落地: " + place, "ISP/ASN: " + isp + (asn ? " AS" + asn : ""), "IP2Location风险原分: " + fraud + (level ? " (" + level + ")" : ""), "类型: " + type + (usage ? " [" + usage + "]" : ""), "说明: CF节点出口为anycast,风险偏高属正常,入口纯净看优选IP筛选"];
    $notification.post("节点纯净度检测", ip + " 风险" + fraud, lines.join("\n")); $done({});
  });
});

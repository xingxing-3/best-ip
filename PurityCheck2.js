// 节点纯净度检测 v2
let finished = false;
function finish(title, content) { if (finished) return; finished = true; $done({ title: title, content: content }); }
setTimeout(function () { finish("节点纯净度检测", "检测超时，请换节点重试"); }, 15000);
try {
  $httpClient.get("https://ipwho.is/", function (err, resp, data) {
    if (err || !data) { finish("节点纯净度检测", "获取出口IP失败: " + (err || "空响应")); return; }
    let raw = {}; try { raw = JSON.parse(data); } catch (e) { finish("节点纯净度检测", "出口数据解析失败"); return; }
    const ip = raw.ip || ""; const isp = (raw.connection && raw.connection.isp) || ""; const asn = raw.connection && raw.connection.asn;
    const place = [raw.country, raw.region, raw.city].filter(Boolean).join(" / ");
    $httpClient.get("https://api.ip2location.io/?ip=" + ip, function (e2, s2, d2) {
      let r = {}; try { r = JSON.parse(d2 || "{}"); } catch (e) {}
      const fraud = (r.fraud_score !== undefined && r.fraud_score !== null) ? r.fraud_score : "免费接口未返回";
      const usage = r.usage_type || (r.is_proxy ? "Proxy" : "");
      let type = "未知"; if (/DCH|CDN|SES/i.test(usage)) type = "机房/CDN"; else if (/ISP|MOB|RES/i.test(usage)) type = "家宽/住宅倾向";
      const level = typeof fraud === "number" ? (fraud <= 25 ? "低风险" : fraud <= 50 ? "中风险" : "高风险") : "";
      finish("节点纯净度检测", ["出口IP: " + ip, "落地: " + place, "ISP/ASN: " + isp + (asn ? " AS" + asn : ""), "IP2Location风险原分: " + fraud + (level ? " (" + level + ")" : ""), "类型: " + type + (usage ? " [" + usage + "]" : "")].join("\n"));
    });
  });
} catch (e) { finish("节点纯净度检测", "脚本异常: " + e); }

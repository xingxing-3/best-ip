// 节点纯净度检测 - IPPure 权威接口
let finished = false;
function finish(content) { if (finished) return; finished = true; $done({ title: "节点纯净度检测", content: content }); }
setTimeout(function () { finish("检测超时，请换节点重试"); }, 15000);
$httpClient.get("https://my.ippure.com/v1/info", function (err, resp, data) {
  if (err || !data) { finish("IPPure 接口请求失败: " + (err || "空响应")); return; }
  let r = {}; try { r = JSON.parse(data); } catch (e) { finish("IPPure 数据解析失败"); return; }
  const score = (r.fraudScore !== undefined && r.fraudScore !== null) ? r.fraudScore : "无评分(IPv6不评分)";
  const level = typeof score === "number" ? (score <= 15 ? "低风险" : score <= 35 ? "较低风险" : score <= 55 ? "中等风险" : score <= 75 ? "偏高风险" : "高风险") : "";
  finish(["出口IP: " + (r.ip || "-"), "落地: " + [r.country, r.region, r.city].filter(Boolean).join(" / "), "ISP/ASN: " + (r.asOrganization || "-") + (r.asn ? " AS" + r.asn : ""), "IPPure风险分: " + score + (level ? " (" + level + ")" : ""), "类型: " + (r.isResidential === true ? "住宅IP" : r.isResidential === false ? "机房IP" : "未知") + " / " + (r.isBroadcast === true ? "广播IP" : r.isBroadcast === false ? "原生IP" : "属性未知")].join("\n"));
});

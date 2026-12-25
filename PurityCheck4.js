// 节点纯净度检测 - Scamalytics 权威风险分
let finished = false;
function finish(content) { if (finished) return; finished = true; $done({ title: "节点纯净度检测", content: content }); }
setTimeout(function () { finish("检测超时，请换节点重试"); }, 20000);
$httpClient.get("https://ipwho.is/", function (err, resp, data) {
  if (err || !data) { finish("获取出口IP失败"); return; }
  let r = {}; try { r = JSON.parse(data); } catch (e) { finish("出口数据解析失败"); return; }
  const ip = r.ip || ""; const place = [r.country, r.region, r.city].filter(Boolean).join(" / "); const isp = (r.connection && r.connection.isp) || "";
  $httpClient.get({ url: "https://scamalytics.com/ip/" + ip, headers: { "User-Agent": "Mozilla/5.0" } }, function (e2, s2, d2) {
    const html = d2 || "";
    const m = html.match(/Fraud Score:\s*(\d+)/i) || html.match(/"score":"(\d+)"/);
    const score = m ? m[1] : "查不到";
    const risk = /Low Risk/i.test(html) ? "低风险" : /Medium Risk/i.test(html) ? "中风险" : /High Risk/i.test(html) ? "高风险" : "";
    const commercial = /commercial server/i.test(html) ? "机房/商业服务器" : /domestic/i.test(html) ? "家宽倾向" : "未知";
    finish(["出口IP: " + ip, "落地: " + place, "ISP: " + isp, "Scamalytics风险分: " + score + "/100" + (risk ? " (" + risk + ")" : ""), "类型: " + commercial].join("\n"));
  });
});

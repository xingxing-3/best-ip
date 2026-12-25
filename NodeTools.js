// NodeTools 节点工具 - 星星自写替代版
const $ = { done: (o) => $done(o || {}) };
function get(url, cb) { $httpClient.get({ url, timeout: 8000, headers: { "User-Agent": "Mozilla/5.0" } }, (err, resp, data) => { cb(err, resp ? resp.status : 0, data || ""); }); }
const start = Date.now();
get("https://ipwho.is/", (err, status, data) => {
  let raw = {}; try { raw = JSON.parse(data); } catch (e) {}
  const info = { ip: raw.ip, country_name: raw.country, region: raw.region, city: raw.city, org: raw.connection && raw.connection.isp, asn: raw.connection && ("AS" + raw.connection.asn), timezone: raw.timezone && raw.timezone.id };
  const latency = Date.now() - start; const lines = [];
  lines.push("出口IP: " + (info.ip || "获取失败"));
  lines.push("落地: " + [info.country_name, info.region, info.city].filter(Boolean).join(" / "));
  lines.push("ISP/ASN: " + (info.org || "-") + " " + (info.asn || ""));
  lines.push("时区: " + (info.timezone || "-"));
  lines.push("接口延迟: " + latency + "ms");
  const tests = [["Netflix","https://www.netflix.com/title/80018499"],["YouTube","https://www.youtube.com/premium"],["ChatGPT","https://chatgpt.com/"],["Disney+","https://www.disneyplus.com/"]];
  let doneCount = 0; const results = {};
  tests.forEach(([name, url]) => { get(url, (e, s) => { results[name] = e ? "不可达" : (s >= 200 && s < 400 ? "可达(" + s + ")" : "受限(" + s + ")"); doneCount++; if (doneCount === tests.length) { lines.push("— 流媒体粗测 —"); tests.forEach(([n]) => lines.push(n + ": " + results[n])); $notification.post("节点工具 NodeTools", info.ip || "", lines.join("\n")); $.done(); } }); });
});

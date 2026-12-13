import test from "node:test";
import assert from "node:assert/strict";
import { duration, priceSummary, progressView, quote, usageView } from "../static/usage.js";

const example = {
  provider: "codex", model: "gpt-6.2-sol", inputTokens: 186145, cachedInputTokens: 0, outputTokens: 1796,
};

test("price of the three known receipts, excluding an outstanding request", () => {
  assert.equal(quote(example).usd, 0.39025);
  assert.equal(quote({...example, cachedInputTokens: 100000}).usd, 0.20025);
  assert.equal(quote({...example, cachedInputTokens: 200000}), null);
  assert.equal(quote({...example, outputTokens: undefined}), null);
});

test("price tiers, custom rates, and unpriced providers", () => {
  assert.deepEqual(quote({...example,inputTokens:272000}).rates, [2,0.1,10]);
  assert.deepEqual(quote({...example,inputTokens:272001}).rates, [4,0.2,15]);
  assert.equal(quote({...example,provider:"http"}), null);
  assert.equal(quote({...example,model:"unknown"}), null);
  assert.equal(quote(example,[0,0,0]).usd, 0);
  const custom = quote({...example, provider:"http"},[7,1,15]);
  assert.equal(custom.usd.toFixed(6),"1.329955");
});

test("OpenAI direct uses the published model tiers independently of custom HTTP rates", () => {
  const direct = {...example, provider:"openai"};
  assert.deepEqual(quote(direct).rates, [2, 0.1, 10]);
  assert.deepEqual(quote({...direct, inputTokens:272001}).rates, [4, 0.2, 15]);
  assert.equal(quote({...direct, model:"other"}), null);
});

test("separate large and small prompts before summing reference charges", () => {
  const groups = [
    {...example, calls:3, inputTokens:310000, longContext:false},
    {...example, calls:1, inputTokens:310000, longContext:true},
    {...example, calls:2, model:"other"},
  ];
  const {count, total, prices} = priceSummary(groups);
  assert.equal(count, 4);
  assert.equal(prices[0].toFixed(4),"1.8600");
  assert.equal(total.toFixed(4),"1.9049");
});

const ui = {esc: String, badge: String, icon: String, panelhead: String};
test("zero cache, pending and unknown usage stay separate in the view", () => {
  const metrics = {...example, modelCalls:5, reportedTokens:187941, pendingCalls:1, missingUsageCalls:1,
    billingGroups:[{...example, calls:3}], elapsedSeconds:806.931};
  const html = usageView(metrics, true, ui, Date.now()/1000);
  for (const s of ["1 次等待中", "1 次缺用量", "缓存命中率 0.0%", "3 / 5 次已计价", "$0.3903", "13 分 26 秒"])
    assert.ok(html.includes(s),s);
  assert.equal(duration(3661),"1 小时 1 分 1 秒");
});

test("source percentage is local and distinct from a whole job estimate", () => {
  const progress = {turn:1, source:{completed:1,sizes:[12,4,3]},
    estimate:{scope:"file", samples:3, meanSeconds:20,maxSeconds:40,lowSeconds:60,highSeconds:300}};
  const html = progressView({state:"running", progress},ui,"source");
  assert.match(html,/25%/);
  assert.match(html,/文件生成预计剩余/);
  assert.doesNotMatch(html,/整库预计剩余/);
  assert.equal(progressView({state:"passed", progress},ui,"publish"),"");
});

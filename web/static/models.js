const providers = {
  codex: ["本机 Codex", "terminal", "使用 ChatGPT 登录"],
  openai: ["OpenAI API", "cloud", "使用项目额度"],
  http: ["兼容接口", "server", "自定义 API 地址"],
};

export function modelSummary(settings) {
  if (settings.offline) return "本机证据模式 · 不调用模型";
  const { active, profiles } = settings;
  return providers[active] ? providers[active][0] + " · " + profiles[active].model : "未识别的模型设置";
}

export function modelView(view, settings, { esc, icon, icons, pagehead, panelhead, request, changed }) {
  const header = () => pagehead("模型设置", "当前使用 " + modelSummary(settings));
  if (settings.offline) {
    view.innerHTML = header() + '<div class="panel">当前服务以 SO2SRC_SOURCE_MODE=evidence 启动，在线模型已停用。</div>';
    return;
  }
  const selected = providers[settings.active] ? settings.active : "codex";
  view.innerHTML = header() + `
    <div class="model-layout">
      <section class="panel">
        ${panelhead("模型服务", "sliders-horizontal")}
        <div class="model-options" role="radiogroup" aria-label="模型服务">
          ${Object.entries(providers).map(([id, [name, glyph, caption]]) => `
            <label><input type="radio" name="model-provider" value="${id}" ${id === selected ? "checked" : ""}>
            <span>${icon(glyph)}${name}</span><small>${caption}</small></label>`).join("")}
        </div>
        <form id="model-form" autocomplete="off">
          <div id="model-fields"></div>
          <div class="model-controls actions">
            <button type="button" class="btn" id="test-model">${icon("plug")}测试连接</button>
            <button type="submit" class="btn primary">${icon("check")}保存并启用</button>
          </div>
          <div id="model-result" role="status" aria-live="polite"></div>
        </form>
      </section>
      <aside class="panel" id="model-info"></aside>
    </div>`;
  const find = selector => view.querySelector(selector);
  const form = find("#model-form");
  const output = find("#model-result");
  const radios = [...view.querySelectorAll('[name="model-provider"]')];
  let provider;
  function populate() {
    provider = radios.find(r => r.checked).value;
    const item = settings.profiles[provider];
    const local = provider === "codex", official = provider === "openai";
    const external = (label, url) => `<a class="linkbtn" target="_blank" rel="noopener noreferrer"
      href="${url}">${label} ${icon("arrow-up-right")}</a>`;
    find("#model-fields").innerHTML = `
      ${provider === "http" ? `<label>API 根地址
        <input class="input mono" id="model-base" type="url" required maxlength="1024" value="${esc(item.baseUrl)}"
          placeholder="https://example.com/v1" spellcheck="false">
        <small>填写 /v1 所在的根地址，工作台会追加 /chat/completions。</small></label>` : ""}
      <div class="model-line">
        <label>模型名称<input class="input mono" id="model-name" required maxlength="160" spellcheck="false"
          value="${esc(item.model)}" placeholder="输入模型 ID"></label>
        ${provider === "http" ? "" : `<label>推理强度<select id="model-effort">
          ${["low","medium","high","xhigh"].map(e => `<option ${item.effort === e ? "selected" : ""}>${e}</option>`).join("")}
        </select></label>`}
      </div>
      ${local ? "" : `<label>API Key${official ? "" : "（可选）"}
        <input class="input mono" id="model-key" type="password" autocomplete="new-password" spellcheck="false"
          maxlength="4096" ${official && !item.hasKey ? "required" : ""}
          placeholder="${item.hasKey ? "已保存，留空继续使用" : "粘贴此服务的密钥"}">
        <small>密钥保存在系统钥匙串中。更换服务地址时需要重新填写。</small></label>
        ${item.hasKey ? `<button type="button" class="linkbtn" id="forget-model">删除已保存的密钥</button>` : ""}`}
      <p class="subnote">${local ? "测试只检查本机 CLI 版本和 ChatGPT 登录状态。" :
        "测试会向所选接口发送一条简短请求，可能消耗额度。测试内容不含库文件、源码或运行记录。"}</p>`;
    const notes = local
      ? `${panelhead("本机登录", "laptop")}<p>沿用本机 Codex CLI 的 ChatGPT 登录。生成时由 CLI 将还原证据发给 OpenAI。</p>
         <p>在终端运行 <code>codex login</code> 可登录。选择你账号可用的模型，实际运行时才会检查模型权限。</p>`
      : official
        ? `${panelhead("项目额度", "wallet")}<p>使用领取赠金的 API 组织下的项目密钥。当前 Codex 登录可以保持不变。</p>
           <p>工作台直连 <code>api.openai.com/v1/responses</code>。赠金用完后，仍可能消耗付费余额。</p>
           ${external("管理项目密钥", "https://platform.openai.com/api-keys")}
           ${external("查看组织余额", "https://platform.openai.com/settings/organization/billing/overview")}`
        : `${panelhead("接口要求", "shield-check")}<p>仅使用你信任的服务。运行时会向此地址发送还原证据、源码和诊断信息。</p>
           <p>服务须支持 Chat Completions 和严格 JSON Schema。远程地址使用 HTTPS，本机回环地址支持 HTTP。</p>`;
    find("#model-info").innerHTML = notes + `<hr><p class="subnote">保存不会发起模型请求。设置对本工作区的新任务生效，队列空闲时可切换。</p>`;
    output.textContent = "";
    const forget = find("#forget-model");
    if (forget) forget.onclick = () => {
      if (provider === settings.active) {
        output.textContent = "请先保存并启用其他服务，再删除此密钥。";
      } else if (confirm("从系统钥匙串删除此服务的密钥？")) {
        void apply("forget");
      }
    };
    icons();
  }

  async function apply(action) {
    if (action !== "forget" && !form.reportValidity()) return;
    const token = find("#model-key")?.value.trim() || "";
    const fields = { action, provider, revision: settings.revision };
    if (action !== "forget") Object.assign(fields, {
      model: find("#model-name").value.trim(), baseUrl: find("#model-base")?.value.trim() || "",
      effort: find("#model-effort")?.value || "high", apiKey: token,
      useSaved: !token && settings.profiles[provider].hasKey,
    });
    const controls = [...form.querySelectorAll("input, button, select"), ...radios];
    for (const control of controls) control.disabled = true;
    output.className = "subnote";
    output.textContent = action === "test" ? "正在测试连接…" : "正在更新设置…";
    try {
      const result = await request("/api/model", {method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify(fields)});
      if (action !== "test") {
        changed(result.settings);
        if (!form.isConnected) return;
        settings = result.settings;
        find(".heading p").textContent = "当前使用 " + modelSummary(settings);
        populate();
      }
      const u = result.usage;
      output.textContent = result.message + (u ? ` · 输入 ${u.inputTokens} / 输出 ${u.outputTokens} Token` : "");
      output.className = "model-success";
    } catch (e) {
      output.className = "error";
      output.textContent = e.message;
    } finally {
      for (const control of controls) control.disabled = false;
    }
  }
  for (const radio of radios) radio.onchange = populate;
  form.oninput = () => { output.textContent = ""; };
  form.onsubmit = e => { e.preventDefault(); void apply("save"); };
  find("#test-model").onclick = () => void apply("test");
  populate();
}

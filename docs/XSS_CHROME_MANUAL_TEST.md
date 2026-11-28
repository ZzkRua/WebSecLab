# XSS 模块 Chrome 人工验证指南

本指南是待执行的人工浏览器验收步骤，不是验证结果。执行时记录 Chrome 版本、日期、结果和证据；不要预先将任一项目标记为通过。

## 准备

1. 在本机启动 WebSecLab，登录后打开 `http://127.0.0.1:5000/labs/xss`。
2. 打开 Chrome DevTools。Console 的 JavaScript context 下拉框可切换到 `xss-preview-vulnerable` 或 `xss-preview-safe` 对应的 iframe；每次执行 Console 表达式前，先用 `document.documentElement.dataset.mode` 确认当前上下文。
3. Network 面板勾选 Preserve log，并过滤 `labs/xss/preview`。保存请求证据时遮盖 CSRF token、Cookie 和其他会话数据。
4. 所有 payload 只用于本地预览。不要填真实凭据，不要引用外部图片、脚本或网站。不要更改 CSP、Nonce、iframe 属性或项目文件。

Chrome 官方说明：[选择 Console 的 JavaScript context](https://developer.chrome.com/docs/devtools/console/reference#select-javascript-context)；[Sources 面板中的代码断点](https://developer.chrome.com/docs/devtools/javascript/breakpoints)。

## 实验 A：固定 onclick CSP 探针

### 操作步骤

1. 输入普通文本 `probe-check`，点击“运行双预览 →”，让两个 iframe 加载各自的预览文档。
2. 在 Console context 选择漏洞版 iframe，检查：

   ```js
   ({
     mode: document.documentElement.dataset.mode,
     button: Boolean(document.querySelector('button[data-csp-probe]')),
     handler: document.querySelector('button[data-csp-probe]')?.getAttribute('onclick'),
     state: document.querySelector('#csp-probe-result')?.dataset.probeState,
     text: document.querySelector('#csp-probe-result')?.textContent
   })
   ```

   确认 `mode` 是 `vulnerable`，然后点击该 iframe 中的“检查事件属性”。
3. 在相同 Console context 重新检查 `#csp-probe-result`：预期 `data-probe-state` 为 `executed`，文字为“已观察到固定 onclick 处理器执行。”
4. 为检查安全版的**点击前缓存证据**，在 Sources 中选择安全版 iframe 的预览文档，找到 `probeAttrViolationObserved = true;` 并设行断点。重新提交普通文本，等待断点暂停。暂停位置应在页面按钮点击之前。
5. 在 Scope 面板记录 `event.isTrusted`、`event.effectiveDirective`、`event.violatedDirective`、`event.target`、`probeClicked` 和 `probeAttrViolationObserved`。检查事件是否通过代码里的 mode、目标和 `script-src-attr` 条件；单步越过赋值后，确认缓存变量变为 `true`，然后继续运行。
6. 点击安全版 iframe 中的“检查事件属性”，等待状态稳定后检查：

   ```js
   ({
     mode: document.documentElement.dataset.mode,
     state: document.querySelector('#csp-probe-result')?.dataset.probeState,
     text: document.querySelector('#csp-probe-result')?.textContent
   })
   ```

### 预期现象与判定

- 漏洞版：固定 `onclick` 执行，状态为 `executed`。
- 安全版：只有观察到可信、目标匹配且 `effectiveDirective` 或 `violatedDirective` 为 `script-src-attr` 的事件时，点击后才应显示 `blocked` 和“已观察到 CSP 违规……”提示。
- 没有执行标记或匹配违规证据、探针初始化失败或浏览器字段无法确认时，应显示 `unknown`（“无法确认……”）。不要把 CSP 响应头存在本身当作阻止证据。

### 失败时检查与证据边界

- 如果断点没有在点击前暂停，不能声称点击前违规已被缓存；记录为“缓存时机无法确认”。随后点击仍可观察最终状态，但不要补推缓存结论。
- 如果安全版显示 `unknown`，检查 Console 是否有 CSP 报告、断点是否命中、事件字段与 target 是否符合页面过滤条件。不要把任意 CSP 事件（例如 `img-src`）当成事件属性拦截证据。
- 保存两个 iframe 各自的 Console 状态、断点处的事件字段/Scope 截图，以及 Chrome 版本。Console 的 `onclick` 属性存在只能证明属性在 DOM 中，不能证明它执行或被 CSP 阻止。

## 实验 B：图片 onerror

### 操作步骤

1. 使用本地无害 payload：

   ```html
   <img src=x onerror="document.body.dataset.xssImageError='handler-ran'">
   ```

   `src=x` 是相对路径，预览 CSP 的 `img-src 'none'` 应阻止资源加载；不使用外部地址。
2. 为单独观察图片 `error` 事件，在漏洞版预览源码中的 `node.innerHTML=payload;` 行设置断点。重新提交上述输入；断点暂停在 Sink 执行前时，确认 Console context 的 `mode` 为 `vulnerable`，然后在该 iframe context 临时注册观察器：

   ```js
   window.__xssImageEvidence = { errors: [], violations: [] };
   document.querySelector('#output').addEventListener('error', event => {
     window.__xssImageEvidence.errors.push({
       target: event.target?.tagName,
       isTrusted: event.isTrusted
     });
   }, true);
   document.addEventListener('securitypolicyviolation', event => {
     window.__xssImageEvidence.violations.push({
       effectiveDirective: event.effectiveDirective,
       violatedDirective: event.violatedDirective,
       blockedURI: event.blockedURI
     });
   }, true);
   ```

3. 继续执行。在漏洞版 iframe context 检查：

   ```js
   ({
     mode: document.documentElement.dataset.mode,
     imageCreated: Boolean(document.querySelector('#output img')),
     errorHandlerMarker: document.body.dataset.xssImageError,
     evidence: window.__xssImageEvidence
   })
   ```

   同时查看 Console/Network 的 CSP 诊断，记录资源是否被 `img-src` 阻止。错误事件观察器是 DevTools 中的临时运行时探针，不会修改项目文件。
4. 检查安全版 iframe：预期 `#output img` 不存在，`#output.textContent` 保留完整输入，`errorHandlerMarker` 不存在。不要为安全版输入创建 HTML sink。

### 预期现象与判定

分别记录三件事：

1. **HTML 解析：**漏洞版是否创建 `img` 元素；安全版是否只显示文本。
2. **资源和事件：**是否有 `img-src` 拦截证据；观察器是否捕获该图片的可信 `error` 事件。
3. **事件处理器执行：**漏洞版是否出现 `errorHandlerMarker === 'handler-ran'`；安全版由于 `textContent` 不创建图片，不会到达该图片事件处理器。

安全版这个图片输入没有创建带 `onerror` 的元素，因此它本身**不能证明** `script-src-attr 'none'` 成功阻止了该属性。安全版 CSP 的事件属性结论应由实验 A 的固定 onclick 探针单独验证。`img-src` 违规、图片 `error` 事件和内联处理器被阻止是三类独立证据。

### 失败时检查与证据边界

- 若图片元素不存在，先确认输入进入漏洞版、mode 正确且检查的是 iframe 自身 DOM。
- 若图片存在但没有 `img-src` 诊断，记录实际 CSP 和 Network 现象；不要假定加载已被阻止。
- 若没有捕获 `error` 事件，不要据 `complete` 或 `naturalWidth` 单独声称事件已触发；记为“无法确认”。
- 若没有 marker，可能是事件未触发、CSP 未允许属性、观察器/上下文选择错误或执行报错。用 `img-src` 与 `script-src-attr` 各自的诊断区分原因。
- 保存 Elements 中的元素状态、Console/Network 违规记录、观察器结果和 handler marker。它们只能证明本次 Chrome、当前策略和本地输入的行为，不能证明其他浏览器或其他 HTML 上下文相同。

## 实验 C：iframe 隔离

### 操作步骤

1. 在父页面的 Console context 检查两个 iframe 的真实属性：

   ```js
   [...document.querySelectorAll('iframe.xss-preview-frame')].map(frame => ({
     title: frame.title,
     name: frame.name,
     sandboxAttribute: frame.getAttribute('sandbox'),
     sandboxTokens: [...frame.sandbox],
     extraPermissions: [...frame.sandbox].filter(token =>
       token !== 'allow-scripts'
     )
   }))
   ```

   两个 `sandboxAttribute` 和 token 列表预期都只有 `allow-scripts`，没有 `allow-same-origin`、`allow-forms`、`allow-popups` 或 `allow-top-navigation` 权限 token。
2. 分别切换到两个 iframe 的 Console context，确认 `document.documentElement.dataset.mode` 与 frame 名称相符。尝试只读访问父文档：

   ```js
   (() => {
     try {
       void parent.document.documentElement;
       return 'unexpectedly accessible';
     } catch (error) {
       return error.name;
     }
   })()
   ```

   预期访问被浏览器拒绝（通常为 `SecurityError`）。不要尝试修改父页面，也不要发起弹窗或顶层导航。

### 失败时检查与证据边界

- 如果 token 列表出现其他权限，记录实际 DOM 属性并停止，不要在浏览器中修改 sandbox 来“修复”实验。
- 保存父页 Elements/Console 的两个 iframe 属性结果，以及子 frame 访问父 DOM 的异常名称。
- 属性列表证明页面声明的 sandbox token；父 DOM 异常证明本次浏览器上下文拒绝了该访问。它们不证明 iframe 不能导航自身；本指南也不尝试顶层导航。

## 实验 D：双 POST 与 DOM 输出

### 操作步骤

1. 在父页面输入无害 HTML：`<b>browser-check</b>`，点击“运行双预览 →”。
2. 在 Network 中找到两条 `/labs/xss/preview` 请求，逐条检查 Request Method 为 POST、URL 不带查询参数；在 Form Data 中确认一条 `mode=vulnerable`、另一条 `mode=safe`，两条 payload 相同。不要截图泄露 CSRF Token。
3. 根据父页 iframe 的 `name`（`xss-preview-vulnerable`、`xss-preview-safe`）和各自 Console context 的 `document.documentElement.dataset.mode`，确认响应加载到了对应预览。`target` 是表单导航目标，不是请求体字段；用 iframe 名称与响应 mode 对照它。
4. 在漏洞版 Console context 检查：

   ```js
   (() => {
     const output = document.querySelector('#output');
     return {
       mode: document.documentElement.dataset.mode,
       boldElementCreated: Boolean(output.querySelector('b')),
       textContent: output.textContent,
       innerHTML: output.innerHTML
     };
   })()
   ```

   再在安全版 context 执行同一段检查。

### 预期现象与判定

- Network 显示两个独立 POST，payload 在请求体，URL 没有 `payload=`；Form Data 的 mode 分别正确。
- 漏洞版 `boldElementCreated` 为 `true`，显示粗体 `browser-check`；安全版为 `false`，`textContent` 是原始 `<b>browser-check</b>`。
- 保存 Network 的两条请求（遮盖 CSRF）、每个 iframe 的 mode 和输出检查结果。`form.submit()` 状态只说明父页面调用了提交；Network 请求才证明浏览器发出了请求，iframe 文档和 DOM 检查才证明本次响应已加载及输出结果。

### 失败时检查与证据边界

- 少于两条请求：检查父页提交状态、Network 过滤器和浏览器是否拦截导航。
- URL 出现 payload 或请求不是 POST：记录 Request URL/Method，不要把页面提示当作请求证据。
- mode 与 iframe 不匹配：核对目标 frame 名称、Network 中的请求和各 frame 的 Console context。
- 结果只适用于本次 Chrome 与该输入；它不能证明所有输入上下文都安全，也不能替代服务器端 CSRF、认证及长度限制测试。

## 人工结果记录

以下项目留给执行者填写，不预设通过状态：

| 项目 | Chrome 版本 | 结果（通过/失败/无法确认） | 证据文件或备注 |
| --- | --- | --- | --- |
| A 漏洞版固定 onclick |  |  |  |
| A 安全版违规缓存与点击结果 |  |  |  |
| B 图片元素、img-src、error 与 handler |  |  |  |
| C iframe 属性和父 DOM 隔离 |  |  |  |
| D 双 POST、URL 和 DOM 输出 |  |  |  |


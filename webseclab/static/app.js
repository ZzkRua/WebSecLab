document.addEventListener('click', (event) => {
  const button = event.target.closest('.fill-value');
  if (!button) return;
  const input = document.querySelector(`[name="${CSS.escape(button.dataset.target)}"]`);
  if (button.dataset.step) {
    const stepInput = (input ? input.closest('form') : document)?.querySelector('input[name="step"]');
    if (stepInput) stepInput.value = button.dataset.step;
  }
  if (input) { input.value = button.dataset.value; input.focus(); }
});

document.addEventListener('click', (event) => {
  const codeLine = event.target.closest('.sqli-code-line');
  const explanation = document.querySelector('#sqli-code-explanation');
  if (codeLine && explanation) {
    document.querySelectorAll('.sqli-code-line.is-selected').forEach((line) => {
      line.classList.remove('is-selected');
    });
    codeLine.classList.add('is-selected');
    explanation.textContent = codeLine.dataset.explanation;
    return;
  }

  const flowStep = event.target.closest('.sqli-flow-step');
  if (!flowStep) return;
  if (explanation) explanation.textContent = flowStep.dataset.explanation;

  const target = document.getElementById(flowStep.dataset.target);
  if (target) {
    const sourcePanel = target.closest('details');
    if (sourcePanel) sourcePanel.open = true;
    document.querySelectorAll('.sqli-code-line.is-flow-target').forEach((line) => {
      line.classList.remove('is-flow-target');
    });
    target.classList.add('is-flow-target');
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
});

document.addEventListener('submit', (event) => {
  const form = event.target.closest('[data-xss-form]');
  if (!form) return;

  event.preventDefault();
  const payloadField = form.elements.namedItem('payload');
  const csrfField = form.elements.namedItem('csrf_token');
  const payload = payloadField.value.slice(0, 500);
  const csrfToken = csrfField.value;
  const frames = document.querySelectorAll('[data-xss-preview-mode]');
  const flowPayload = document.querySelector('[data-xss-flow-payload]');
  const flowStatus = document.querySelector('[data-xss-flow-status]');
  let submittedModes = 0;

  if (flowPayload) flowPayload.textContent = payload || '（空字符串）';
  document.querySelectorAll('.xss-flow-node.is-observed').forEach((node) => {
    node.classList.remove('is-observed');
  });
  document.querySelectorAll('.xss-flow-lane.is-requested').forEach((lane) => {
    lane.classList.remove('is-requested');
  });
  document.querySelectorAll('[data-xss-flow-lane-state]').forEach((state) => {
    state.textContent = '等待提交';
  });
  document.querySelectorAll(
    '[data-xss-flow-node="source"], [data-xss-flow-node="client-read"], [data-xss-flow-node="client-post"]'
  ).forEach((node) => node.classList.add('is-observed'));
  if (flowStatus) {
    flowStatus.textContent = '父页面已捕获本次输入，正在分别调用两个 POST 表单。后端响应和 iframe 内的显示结果尚未由父页面确认。';
  }

  frames.forEach((frame) => {
    const mode = frame.dataset.xssPreviewMode;
    const lane = Array.from(document.querySelectorAll('[data-xss-flow-lane]'))
      .find((candidate) => candidate.dataset.xssFlowLane === mode);
    if (lane) {
      const modeDisplay = lane.querySelector('[data-xss-flow-mode]');
      const targetDisplay = lane.querySelector('[data-xss-flow-target]');
      const laneState = lane.querySelector('[data-xss-flow-lane-state]');
      if (modeDisplay) modeDisplay.textContent = mode;
      if (targetDisplay) targetDisplay.textContent = frame.title;
      if (laneState) laneState.textContent = '正在调用 POST';
    }

    const previewForm = document.createElement('form');
    previewForm.method = 'post';
    previewForm.action = form.action;
    previewForm.target = frame.name;
    previewForm.hidden = true;

    [['csrf_token', csrfToken], ['mode', frame.dataset.xssPreviewMode], ['payload', payload]]
      .forEach(([name, value]) => {
        const field = document.createElement('input');
        field.type = 'hidden';
        field.name = name;
        field.value = value;
        previewForm.append(field);
      });

    document.body.append(previewForm);
    try {
      previewForm.submit();
      submittedModes += 1;
      if (lane) {
        lane.classList.add('is-requested');
        const laneState = lane.querySelector('[data-xss-flow-lane-state]');
        if (laneState) laneState.textContent = 'form.submit() 已调用 · 响应未知';
      }
      if (lane) {
        const requestNode = lane.querySelector(`[data-xss-flow-node="${mode}-http"]`);
        if (requestNode) requestNode.classList.add('is-observed');
      }
    } catch (error) {
      if (lane) {
        const laneState = lane.querySelector('[data-xss-flow-lane-state]');
        if (laneState) laneState.textContent = 'POST 调用失败';
      }
    } finally {
      previewForm.remove();
    }
  });

  const status = document.querySelector('[data-xss-status]');
  if (submittedModes === frames.length && frames.length === 2) {
    if (status) status.textContent = '同一份输入已分别以 POST 提交到漏洞预览和安全预览。';
    if (flowStatus) {
      flowStatus.textContent = '父页面已对两个目标调用 form.submit()；这不代表服务器已响应，也不代表 Sink 已执行。请直接观察两个隔离预览。';
    }
  } else {
    if (status) status.textContent = '至少一个预览的 POST 调用未能完成，请检查页面状态后重试。';
    if (flowStatus) flowStatus.textContent = `已调用 ${submittedModes} 个预览目标的 form.submit()；未确认的目标和所有响应结果均保持未验证。`;
  }
});

document.addEventListener('click', (event) => {
  const toggle = event.target.closest('[data-xss-audit-toggle], [data-audit-toggle]');
  if (!toggle) return;

  const answerId = toggle.getAttribute('aria-controls');
  const answer = answerId ? document.getElementById(answerId) : null;
  if (!answer) return;

  const expanded = toggle.getAttribute('aria-expanded') === 'true';
  answer.hidden = expanded;
  toggle.setAttribute('aria-expanded', String(!expanded));
  toggle.textContent = expanded ? '展开参考解析' : '收起参考解析';
});

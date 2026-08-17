// release-gate Cloudflare Worker
// POST /release-gate -> { "decision": "promote|block", "violations": [...] }

const REQUIRED_PERMISSIONS = {
  "contents": "read",
  "packages": "write",
  "id-token": "none",
};

function checkPermissions(permissions) {
  if (!permissions || typeof permissions !== "object") return false;
  const keys = Object.keys(permissions);
  if (keys.length !== 3) return false;
  for (const [k, v] of Object.entries(REQUIRED_PERMISSIONS)) {
    if (permissions[k] !== v) return false;
  }
  return true;
}

function isPinnedSha(ref) {
  return typeof ref === "string" && /^[0-9a-f]{40}$/.test(ref);
}

function actionsAllPinned(actions) {
  if (!Array.isArray(actions)) return false;
  for (const a of actions) {
    if (!a || typeof a !== "object") return false;
    if (a.owner === "actions") {
      continue;
    }
    if (!isPinnedSha(a.ref)) return false;
  }
  return true;
}

function evaluate(payload) {
  const violations = [];

  const target = payload.target;
  const event = payload.event;
  const ref = payload.ref;
  const workflow = payload.workflow || {};
  const image = payload.image || {};

  if (!checkPermissions(workflow.permissions)) {
    violations.push("EXCESS_PERMISSION");
  }

  if (workflow.trigger === "pull_request_target") {
    violations.push("UNSAFE_PR_TRIGGER");
  }

  if (
    workflow.testsPassed !== true ||
    workflow.matrixComplete !== true ||
    workflow.failFast !== false
  ) {
    violations.push("TESTS_INCOMPLETE");
  }

  if (!actionsAllPinned(workflow.actions)) {
    violations.push("MUTABLE_ACTION");
  }

  if (image.multiStage !== true) {
    violations.push("SINGLE_STAGE_IMAGE");
  }
  if (image.runsAsRoot !== false) {
    violations.push("ROOT_RUNTIME");
  }
  if (image.secretMode !== "none" && image.secretMode !== "buildkit") {
    violations.push("SECRET_IN_LAYER");
  }
  if (image.criticalVulnerabilities !== 0) {
    violations.push("CRITICAL_CVE");
  }
  if (image.digestPinned !== true) {
    violations.push("UNPINNED_IMAGE");
  }

  if (target === "production") {
    if (event !== "push" || ref !== "refs/heads/main") {
      violations.push("INVALID_PRODUCTION_REF");
    }
    if (workflow.environmentApproval !== true) {
      violations.push("APPROVAL_REQUIRED");
    }
  }

  return {
    decision: violations.length === 0 ? "promote" : "block",
    violations,
  };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname !== "/release-gate") {
      return new Response("Not found", { status: 404 });
    }
    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }

    let payload;
    try {
      payload = await request.json();
    } catch (e) {
      return new Response(
        JSON.stringify({ error: "Invalid JSON body" }),
        { status: 400, headers: { "content-type": "application/json" } }
      );
    }

    const result = evaluate(payload);

    return new Response(JSON.stringify(result), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
};
// Artificial load on the webmail: virtual users read mail folders and search.
// One login only, in setup(): the login route is rate limited, so users share the session.
import http from "k6/http";
import { check, sleep } from "k6";

const BASE = __ENV.BASE_URL || "http://localhost:8000";

export const options = {
  stages: [
    { duration: "30s", target: 20 }, // ramp up
    { duration: "2m", target: 20 },  // steady load
    { duration: "15s", target: 0 },  // ramp down
  ],
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<500"],
  },
};

export function setup() {
  const page = http.get(`${BASE}/login`);
  const token = page.html().find("input[name=csrf_token]").attr("value");
  const res = http.post(
    `${BASE}/login`,
    { csrf_token: token, username: __ENV.K6_USER, password: __ENV.SEED_PASSWORD },
    { redirects: 0 },
  );
  if (res.status !== 302) throw new Error(`login failed with status ${res.status}`);
  return { session: res.cookies.session[0].value };
}

export default function (data) {
  const params = { cookies: { session: data.session } };
  for (const path of ["/mail/inbox", "/mail/sent", "/mail/search?q=report"]) {
    const res = http.get(`${BASE}${path}`, Object.assign({ redirects: 0 }, params));
    check(res, { "status is 200": (r) => r.status === 200 });
  }
  http.get(`${BASE}/healthz`);
  sleep(0.5);
}

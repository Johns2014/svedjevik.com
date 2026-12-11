export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  // Route: SIGNUP
  if (url.pathname === "/api/signup" && request.method === "POST") {
    try {
      const body = await request.json();
      if (!body.username || !body.password || !body.email) {
        return new Response(JSON.stringify({ success: false, message: "Missing fields" }), {
          status: 400,
          headers: { "Content-Type": "application/json" }
        });
      }

      const encoder = new TextEncoder();
      const data = encoder.encode(body.password);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const passwordHash = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');

      await env.DB.prepare(
        "INSERT INTO users (id, username, password_hash, firstName, LastName, email, age, school, grade, is_approved, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending')"
      ).bind(crypto.randomUUID(), body.username, passwordHash, body.firstName, body.lastName, body.email, body.age, body.school, body.grade).run();

      return new Response(JSON.stringify({ success: true, message: "Created! Pending approval." }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    } catch (e) {
      return new Response(JSON.stringify({ success: false, message: "Registration failed" }), {
        status: 500,
        headers: { "Content-Type": "application/json" }
      });
    }
  }

  // Route: LOGIN
  if (url.pathname === "/api/login" && request.method === "POST") {
    try {
      const body = await request.json();
      const encoder = new TextEncoder();
      const data = encoder.encode(body.password);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data, { name: "SHA-256" });
      const passwordHash = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');

      const result = await env.DB.prepare(
        "SELECT * FROM users WHERE username = ? AND password_hash = ? AND is_approved = 1"
      ).bind(body.username, passwordHash).first();

      if (result) {
        return new Response(JSON.stringify({ success: true, role: result.is_admin ? 'admin' : 'user', username: result.username }), {
          headers: { 
            "Content-Type": "application/json",
            "Set-Cookie": `session=${result.id}; HttpOnly; Secure; SameSite=Strict; Path=/`
          }
        });
      }

      return new Response(JSON.stringify({ success: false, message: "Auth failed" }), {
        status: 401,
        headers: { "Content-Type": "application/json" }
      });
    } catch (e) {
      return new Response(JSON.stringify({ success: false, message: "Login error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" }
      });
    }
  }

  // Route: ADMIN
  if (url.pathname.startsWith("/api/admin/") && request.method === "POST") {
    const cookie = request.headers.get("Cookie") || "";
    if (!cookie.includes("session")) {
      return new Response(JSON.stringify({ success: false, message: "No session" }), {
        status: 403,
        headers: { "Content-Type": "application/json" }
      });
    }

    const pathParts = url.pathname.split("/");
    const action = pathParts[3]; 
    const userId = pathParts[4];

    if (action === "approve") {
      await env.DB.prepare("UPDATE users SET is_approved = 1 WHERE id = ?").bind(userId).run();
      return new Response(JSON.stringify({ success: true }), {
        headers: { "Content-Type": "application/json" }
      });
    }
    if (action === "deny") {
      await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(userId).run();
      return new Response(JSON.stringify({ success: true }), {
        headers: { "Content-Type": "application/json" }
      });
    }
  }

  return new Response("Not Found", { status: 404 });
}

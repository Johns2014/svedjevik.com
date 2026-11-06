export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  // 1. SIGNUP
  if (url.pathname === "/api/signup" && request.method === "POST") {
    try {
      const body = await request.json();
      
      // Basic validation
      if (!body.username || !body.password || !body.email) {
        return new Response(JSON.stringify({ success: false, message: "Missing required fields" }), { status: 400 });
      }

      // Password Hashing using Web Crypto API (SHA-256 for this example, but use Argon2/Scrypt in production)
      const encoder = new TextEncoder();
      const data = encoder.encode(body.password);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const passwordHash = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');

      // Cloudflare D1 Query
      await env.DB.prepare(
        "INSERT INTO users (id, username, password_hash, firstName, lastName, email, age, school, grade, is_approved, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending')"
      ).bind(crypto.randomUUID(), body.username, passwordHash, body.firstName, body.lastName, body.email, body.age, body.school, body.grade).run();

      return new Response(JSON.stringify({ success: true, message: "Account created! Waiting for admin approval." }), {
        headers: { "Content-Type": "application/json" }
      });
    } catch (e) {
      return new Response(JSON.stringify({ success: false, message: "Registration failed. Username might be taken." }), { status: 400 });
    }
  }

  // 2. LOGIN
  if (url.pathname === "/api/login" && request.method === "POST") {
    try {
      const body = await request.json();
      
      const encoder = new TextEncoder();
      const data = encoder.encode(body.password);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const passwordHash = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');

      const result = await env.DB.prepare(
        "SELECT * FROM users WHERE username = ? AND password_hash = ? AND is_approved = 1"
      ).bind(body.username, passwordHash).first();

      if (result) {
        // Create a simple session (In production, use a signed JWT)
        const response = new Response(JSON.stringify({ success: true, role: result.is_admin ? 'admin' : 'user', username: result.username }), {
          headers: { 
            "Content-Type": "application/json",
            "Set-Cookie": `session=${result.id}; HttpOnly; Secure; SameSite=Strict; Path=/`
          }
        });
        return response;
      }

      return new Response(JSON.stringify({ success: false, message: "Invalid credentials or account not approved" }), {
        status: 401,
        headers: { "Content-Type": "application/json" }
      });
    } catch (e) {
      return new Response(JSON.stringify({ success: false, message: "Login error" }), { status: 500 });
    }
  }

  // 3. ADMIN ACTIONS (Approve/Deny)
  if (url.pathname.startsWith("/api/admin/") && request.method === "POST") {
    const cookie = request.headers.get("Cookie") || "";
    // Simple check for the admin session cookie
    if (!cookie.includes("session")) {
      return new Response(JSON.stringify({ success: false, message: "Unauthorized" }), { status: 403 });
    }

    const action = url.pathname.split("/")[3]; 
    const userId = url.pathname.split("/")[4];

    if (action === "approve") {
      await env.DB.prepare("UPDATE users SET is_approved = 1 WHERE id = ?").bind(userId).run();
      return new Response(JSON.stringify({ success: true }));
    }
    if (action === "deny") {
      await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(userId).run();
      return new Response(JSON.stringify({ success: true }));
    }
  }

  return new Response("Not Found", { status: 404 });
}

export async function onRequest(context) {
  const { request } = context;
  
  // This handles the POST request from your signup page
  if (request.method === "POST") {
    const body = await request.json();
    
    // DATABASE MOCK (This will be replaced by Cloudflare D1 for the production build)
    // For now, we will simulate a save to a database
    const newUser = {
      id: Date.now().toString(),
      username: body.username,
      password: body.password, // NOTE: In production, we will use a hashing library here
      firstName: body.firstName,
      lastName: body.lastName,
      email: body.email,
      age: body.age,
      school: body.school,
      grade: body.grade,
      is_approved: false,
      status: "pending"
    };

    console.log("New User Registered:", newUser);

    // Success response
    return new Response(JSON.stringify({ 
        success: true, 
        message: "Your account has been created and is awaiting admin approval." 
    }), {
      headers: { "Content-Type": "application/json" }
    });
  }

  return new Response("Signup API Active", { status: 200 });
}
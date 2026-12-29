import { withSupabase } from "jsr:@supabase/server@^1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
};

function json(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: corsHeaders,
  });
}

export default {
  fetch: withSupabase({ auth: "none" }, async (req, ctx) => {
    if (req.method === "OPTIONS") {
      return new Response("ok", { headers: corsHeaders });
    }

    if (req.method !== "POST") {
      return json({ error: "Method not allowed." }, 405);
    }

    try {
      const body = await req.json();
      const rawUsername = body?.username;
      const password = body?.password;

      const username = typeof rawUsername === "string"
        ? rawUsername.trim().toLowerCase()
        : "";

      if (!username || username.length > 120 || typeof password !== "string" || !password) {
        return json({ error: "Enter your username and password." }, 400);
      }

      // Resolve the username privately on the server. Never return the email to the browser.
      const { data: profiles, error: profileError } = await ctx.supabaseAdmin
        .from("profiles")
        .select("email")
        .eq("username", username)
        .limit(2);

      if (profileError) {
        console.error("Username lookup failed:", profileError.message);
        return json({ error: "Unable to sign in right now. Please try again." }, 500);
      }

      // Same response for unknown usernames, duplicate usernames, and wrong passwords.
      if (!profiles || profiles.length !== 1 || !profiles[0]?.email) {
        return json({ error: "Invalid username or password." }, 400);
      }

      const { data, error } = await ctx.supabase.auth.signInWithPassword({
        email: profiles[0].email,
        password,
      });

      if (error || !data?.session) {
        return json({ error: "Invalid username or password." }, 400);
      }

      return json({
        access_token: data.session.access_token,
        refresh_token: data.session.refresh_token,
      });
    } catch (error) {
      console.error(
        "Username login failed:",
        error instanceof Error ? error.message : "Unknown error"
      );
      return json({ error: "Unable to sign in right now. Please try again." }, 500);
    }
  }),
};

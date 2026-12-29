import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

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

function getDefaultKey(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  try {
    const parsed = JSON.parse(raw);
    return typeof parsed?.default === "string" ? parsed.default : undefined;
  } catch {
    return undefined;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return json({ error: "Method not allowed." }, 405);
  }

  try {
    const { username: rawUsername, password } = await req.json();
    const username = typeof rawUsername === "string"
      ? rawUsername.trim().toLowerCase()
      : "";

    if (!username || username.length > 120 || typeof password !== "string" || !password) {
      return json({ error: "Enter your username and password." }, 400);
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")
      ?? getDefaultKey(Deno.env.get("SUPABASE_SECRET_KEYS"));
    const publishableKey = Deno.env.get("SUPABASE_ANON_KEY")
      ?? getDefaultKey(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS"));

    if (!supabaseUrl || !serviceKey || !publishableKey) {
      console.error("Username login is missing Supabase environment configuration.");
      return json({ error: "Username login is not configured yet." }, 503);
    }

    // Only the server uses the privileged key to resolve a username.
    // The user's email is never returned to the browser.
    const adminClient = createClient(supabaseUrl, serviceKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data: profiles, error: profileError } = await adminClient
      .from("profiles")
      .select("email")
      .eq("username", username)
      .limit(2);

    if (profileError) {
      console.error("Username lookup failed:", profileError.message);
      return json({ error: "Unable to sign in right now. Please try again." }, 500);
    }

    if (!profiles || profiles.length !== 1 || !profiles[0]?.email) {
      return json({ error: "Invalid username or password." }, 400);
    }

    const authClient = createClient(supabaseUrl, publishableKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data, error } = await authClient.auth.signInWithPassword({
      email: profiles[0].email,
      password,
    });

    if (error || !data.session) {
      return json({ error: "Invalid username or password." }, 400);
    }

    return json({
      access_token: data.session.access_token,
      refresh_token: data.session.refresh_token,
    });
  } catch (error) {
    console.error("Username login request failed:", error instanceof Error ? error.message : "Unknown error");
    return json({ error: "Unable to sign in right now. Please try again." }, 500);
  }
});

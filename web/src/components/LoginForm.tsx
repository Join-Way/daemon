import { type FormEvent, useState } from "react";
import { ApiError, fetchAgents, UnauthorizedError } from "@/api/client";
import { LogoMark } from "@/components/LogoMark";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function LoginForm({ onLogin }: { onLogin: (token: string) => void }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const token = value.trim();
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      await fetchAgents(token);
      onLogin(token);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setError("That admin token was not accepted.");
      } else if (err instanceof ApiError && err.status === 429) {
        setError("Too many wrong tokens from your address. Wait a minute and try again.");
      } else {
        setError("Could not reach the daemon server.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-svh flex-col items-center justify-center gap-6 p-6">
      <div className="flex flex-col items-center gap-3 text-center">
        <LogoMark className="size-12" />
        <h1 className="text-2xl font-bold tracking-tight">daemon</h1>
        <p className="text-sm text-muted-foreground">
          Enter the admin token (<code>DAEMON_ADMIN_TOKEN</code>).
        </p>
      </div>
      <Card className="w-full max-w-sm">
        <CardContent>
          <form onSubmit={submit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="token">Admin token</Label>
              <Input
                id="token"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={value}
                onChange={(e) => setValue(e.target.value)}
                aria-invalid={error ? true : undefined}
              />
              {error && (
                <p role="alert" className="text-destructive text-sm">
                  {error}
                </p>
              )}
            </div>
            <Button type="submit" disabled={busy || !value.trim()}>
              {busy ? "Checking…" : "Sign in"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </main>
  );
}

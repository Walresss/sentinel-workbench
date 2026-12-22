import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { Navigate, useLocation } from "react-router";
import { api, unwrap } from "../api/client";
import { SESSION, useSessionQuery } from "../session";
import { Fields, TextField } from "../ui/forms";
import { Problem } from "../ui/query";

export function LoginPage() {
  const session = useSessionQuery();
  const location = useLocation();
  const client = useQueryClient();
  useEffect(() => {
    document.title = "Sign in · Sentinel";
  }, []);
  const login = useMutation({
    mutationFn: (fields: Fields) =>
      // The password is sent as typed; only the name is trimmed.
      unwrap(
        api.POST("/api/v1/auth/login", {
          body: { username: fields.text("username"), password: fields.data.get("password") as string },
        }),
      ),
    onSuccess: () => client.invalidateQueries({ queryKey: SESSION }),
  });
  if (session.data) {
    const from = (location.state as { from?: string } | null)?.from;
    return <Navigate to={from?.startsWith("/") && !from.startsWith("//") ? from : "/"} replace />;
  }
  return (
    <main className="alone">
      <h1>Sentinel</h1>
      <p className="note">Smart-contract security research. Access is for named users of this installation.</p>
      <form
        aria-label="Sign in"
        onSubmit={(event) => {
          event.preventDefault();
          login.mutate(new Fields(new FormData(event.currentTarget)));
        }}
      >
        <TextField name="username" label="User name" autoComplete="username" />
        <TextField name="password" label="Password" type="password" autoComplete="current-password" />
        {login.error && <Problem error={login.error} />}
        {!login.error && session.error && <Problem error={session.error} retry={session.refetch} />}
        <div className="buttons">
          <button type="submit" className="primary" disabled={login.isPending}>
            {login.isPending ? "Signing in…" : "Sign in"}
          </button>
        </div>
      </form>
    </main>
  );
}

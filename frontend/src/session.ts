import { QueryCache, QueryClient, useQuery } from "@tanstack/react-query";
import { createContext, use } from "react";
import { api, ApiError, unwrap, type Schemas } from "./api/client";

export type Me = Schemas["MeOut"];
export const SESSION = ["session"] as const;

/** `null`: nobody is signed in. */
export function useSessionQuery() {
  return useQuery({
    queryKey: SESSION,
    staleTime: 60_000,
    queryFn: async (): Promise<Me | null> => {
      try {
        return await unwrap(api.GET("/api/v1/auth/me"));
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      }
    },
  });
}

export function createQueryClient(): QueryClient {
  const client = new QueryClient({
    queryCache: new QueryCache({
      onError: (error) => {
        // The session ended. Drop everything that was loaded with it; the sign-in page follows.
        if (error instanceof ApiError && error.status === 401) endSession(client);
      },
    }),
    defaultOptions: {
      queries: {
        staleTime: 10_000,
        // Only a missing answer is worth a second try. A refusal stays a refusal.
        retry: (count, error) => count < 2 && error instanceof ApiError && error.status === 0,
        retryDelay: 800,
      },
      mutations: { gcTime: 0 },
    },
  });
  return client;
}

export function endSession(client: QueryClient): void {
  client.removeQueries({ predicate: (query) => query.queryKey[0] !== SESSION[0] });
  client.setQueryData(SESSION, null);
}

export const MeContext = createContext<Me | null>(null);

export function useMe(): Me {
  const me = use(MeContext);
  if (!me) throw new Error("used outside a session");
  return me;
}

/** Decides what is offered. What is allowed is decided by the server for every request. */
export function useCan(): (permission: string) => boolean {
  const { permissions } = useMe();
  return (permission) => permissions.includes(permission);
}

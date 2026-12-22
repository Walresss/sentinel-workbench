import { useQuery } from "@tanstack/react-query";
import { api, unwrap } from "./api/client";

/** What this host can run. The answer comes from the backend; the interface assumes nothing. */
export function useExecution() {
  return useQuery({
    queryKey: ["execution"],
    staleTime: 60_000,
    queryFn: () => unwrap(api.GET("/api/v1/system/execution")),
  });
}

export function useChains() {
  return useQuery({ queryKey: ["chains"], staleTime: 60_000, queryFn: () => unwrap(api.GET("/api/v1/chains")) });
}

export function useChainOptions(): [string, string][] {
  const chains = useChains();
  return (chains.data ?? []).map(({ chain }) => [String(chain.id), `${chain.name} (${chain.id})`]);
}

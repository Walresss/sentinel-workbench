import { useInfiniteQuery, type QueryKey } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { ApiError } from "../api/client";
import { Notice, When } from "./basics";

interface Loadable<T> {
  data: T | undefined;
  error: Error | null;
  isPending: boolean;
  isFetching: boolean;
  dataUpdatedAt: number;
  refetch: () => unknown;
}

export function Problem({ error, retry }: { error: Error; retry?: () => unknown }) {
  const known = error instanceof ApiError ? error : new ApiError(0, "CLIENT", "The page could not show this data.");
  const titles: Record<number, string> = {
    0: known.errorClass === "UNREACHABLE" ? "Server not reachable" : "Something went wrong in this page",
    403: "You may not see this",
    404: "Not found",
    409: "The state has changed",
    422: "The server refused this input",
    429: "Too many requests",
    503: "Not available now",
  };
  return (
    <Notice
      tone={known.status === 403 || known.status === 404 ? "warn" : "bad"}
      title={titles[known.status] ?? "Request failed"}
      alert
    >
      <p>
        {known.message}
        {known.retryAfter !== null && ` Try again in ${known.retryAfter} seconds.`}
      </p>
      {known.correlationId && (
        <p className="note">
          Reference for the server log: <code>{known.correlationId}</code>
        </p>
      )}
      {retry && known.status !== 403 && known.status !== 404 && (
        <button type="button" onClick={() => void retry()}>
          Try again
        </button>
      )}
    </Notice>
  );
}

/**
 * The states of one request. Each panel has its own, so one failure never hides the rest of a page. If a refresh
 * fails, the older data stays and says how old it is.
 */
export function Loaded<T>(props: {
  query: Loadable<T>;
  what: string;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  children: (data: T) => ReactNode;
}) {
  const { query } = props;
  if (query.data === undefined) {
    if (query.error) return <Problem error={query.error} retry={query.refetch} />;
    return (
      <p className="loading" role="status">
        Loading {props.what}…
      </p>
    );
  }
  return (
    <>
      {query.error && (
        <Notice tone="warn" title="This data is old" alert>
          <p>
            Last loaded <When at={new Date(query.dataUpdatedAt).toISOString()} />. The refresh failed:{" "}
            {query.error.message}
          </p>
          <button type="button" onClick={() => void query.refetch()}>
            Refresh
          </button>
        </Notice>
      )}
      {props.isEmpty?.(query.data) ? (
        <div className="empty">{props.empty ?? `No ${props.what}.`}</div>
      ) : (
        props.children(query.data)
      )}
    </>
  );
}

interface PageOf<T> {
  items: T[];
  next_cursor?: string | null;
}

export interface Listed<T> {
  items: T[];
  more: boolean;
}

/** Keyset pages from the server, joined. */
export function useList<T>(
  key: QueryKey,
  load: (cursor: string | undefined) => Promise<PageOf<T>>,
  refetchInterval?: (items: T[]) => number | false,
) {
  const query = useInfiniteQuery({
    queryKey: key,
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => load(pageParam),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchInterval: (q) => refetchInterval?.(q.state.data?.pages.flatMap((p) => p.items) ?? []) ?? false,
  });
  const data: Listed<T> | undefined = query.data && {
    items: query.data.pages.flatMap((page) => page.items),
    more: query.hasNextPage,
  };
  return {
    data,
    error: query.error,
    isPending: query.isPending,
    isFetching: query.isFetching,
    dataUpdatedAt: query.dataUpdatedAt,
    refetch: query.refetch,
    loadMore: query.fetchNextPage,
    loadingMore: query.isFetchingNextPage,
  };
}

export function ListEnd<T>({ query }: { query: ReturnType<typeof useList<T>> }) {
  if (!query.data) return null;
  const shown = query.data.items.length;
  return (
    <div className="list-end">
      <span role="status">
        {query.data.more ? `First ${shown} shown. There are more.` : `${shown} shown, complete.`}
      </span>
      {query.data.more && (
        <button type="button" disabled={query.loadingMore} onClick={() => void query.loadMore()}>
          {query.loadingMore ? "Loading…" : "Show more"}
        </button>
      )}
    </div>
  );
}

import { fetchJSON, removePrefix } from "./utils";

export interface BurnLink {
  url: string;
  dl_url: string;
}

export async function create(
  url: string,
  ttlSeconds = 0
): Promise<BurnLink> {
  url = removePrefix(url);
  let api = `/api/burn${url}`;
  const params = new URLSearchParams();
  if (ttlSeconds > 0) params.set("ttl", ttlSeconds.toString());
  const qs = params.toString();
  if (qs) api += `?${qs}`;
  return fetchJSON<BurnLink>(api, {
    method: "POST",
    body: "{}",
  });
}

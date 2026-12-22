import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { api, unwrap, type Schemas } from "../api/client";
import { words } from "../labels";
import { Chips, Facts, Notice, Page, Panel, Status, When } from "../ui/basics";
import { Action, TextField } from "../ui/forms";
import { Loaded } from "../ui/query";

type Setting = Schemas["ProviderSettingOut"];

export function ProvidersPage() {
  const settings = useQuery({
    queryKey: ["provider-settings"],
    queryFn: () => unwrap(api.GET("/api/v1/providers/settings")),
  });
  const ai = useQuery({ queryKey: ["ai-status"], queryFn: () => unwrap(api.GET("/api/v1/ai/status")) });
  return (
    <Page
      title="Providers"
      actions={
        <Action
          label="Read configuration again"
          permission="providers.manage"
          intro="Takes over config/providers.yaml as it is on the server now."
          run={() => unwrap(api.POST("/api/v1/providers/sync"))}
        />
      }
    >
      <p className="note">
        Which providers exist, their limits and whether they are switched on is decided in config/providers.yaml. Here
        you can only store a credential and test a connection. A stored credential is never shown again, to anybody.
      </p>
      <Loaded query={settings} what="providers" isEmpty={(d) => d.length === 0} empty="No provider is configured.">
        {(data) => data.map((setting) => <Provider key={setting.provider_id} setting={setting} />)}
      </Loaded>
      <Panel title="AI provider">
        <Loaded query={ai} what="AI state">
          {(data) => (
            <Notice
              tone={data.configured ? "active" : "quiet"}
              title={data.configured ? data.provider_id : "No AI provider is in use"}
            >
              {data.reason}
            </Notice>
          )}
        </Loaded>
      </Panel>
    </Page>
  );
}

const SOURCES: Record<string, string> = {
  env: "Set, by an environment variable",
  file: "Set, stored on this machine",
  unreadable: "Stored, but it cannot be decrypted",
};

/** Providers with a fixed address, for which only a key is stored: where that key comes from. */
const KEYS: Record<string, string> = {
  anthropic: "From platform.claude.com. It starts with sk-ant-",
  etherscan: "From etherscan.io, page API Dashboard, free of charge. One key serves Ethereum and Base.",
};

function Provider({ setting }: { setting: Setting }) {
  const params = { path: { provider_id: setting.provider_id } };
  const navigate = useNavigate();
  const secret = setting.secret_name !== null;
  const unreadable = setting.secret_protection === "unreadable";
  const stored = setting.secret_source === "file" || unreadable;
  const source = unreadable ? "unreadable" : setting.secret_source;
  return (
    <Panel title={setting.provider_id} aside={<Status code={setting.status} />} note={words(setting.reason)}>
      <Facts
        rows={[
          setting.how_to_enable ? ["How to enable", setting.how_to_enable] : null,
          ["Used for", <Chips key="c" items={setting.capabilities.map(words)} />],
          setting.chain_id === null ? null : ["Chain", setting.chain_id],
          ["In the configuration", setting.enabled ? "Switched on" : "Switched off"],
          setting.public_endpoint ? ["Public endpoint", setting.public_endpoint] : null,
          secret ? ["Credential", source ? (SOURCES[source] ?? source) : "Not set"] : null,
          secret ? ["About the credential", setting.secret_note] : null,
          ["Limits", limits(setting)],
          [
            "Licence record",
            <Link key="l" to={`/admin/compliance/${encodeURIComponent(setting.component_id)}`}>
              {setting.component_id}
            </Link>,
          ],
          [
            "Last connection test",
            setting.last_health_at ? (
              <>
                {words(setting.last_health_status)}, <When at={setting.last_health_at} />
              </>
            ) : (
              "Never"
            ),
          ],
        ]}
      />
      <div className="buttons">
        {setting.can_save_secret && (
          <Action
            label={stored ? "Replace credential" : "Store credential"}
            permission="providers.manage"
            intro="Sent once, over this connection, to the server on this machine. Nobody can read it back here."
            run={(fields) =>
              unwrap(
                api.PUT("/api/v1/providers/{provider_id}/secret", { params, body: { value: fields.text("value") } }),
              )
            }
            doneText="Stored."
          >
            <TextField
              name="value"
              label={KEYS[setting.adapter] ? "API key" : "Endpoint address"}
              type="password"
              autoComplete="new-password"
              hint={KEYS[setting.adapter] ?? "The complete https address, including a key if it has one"}
            />
          </Action>
        )}
        {setting.can_save_secret && stored && (
          <Action
            label="Remove credential"
            permission="providers.manage"
            danger
            intro="The provider stops working until a credential is stored again."
            run={() => unwrap(api.DELETE("/api/v1/providers/{provider_id}/secret", { params }))}
            doneText="Removed."
          />
        )}
        {setting.status === "READY" && setting.adapter === "jsonrpc" && (
          <Action
            label="Test connection"
            permission="providers.manage"
            intro="Read-only. Contacts this provider once."
            run={() => unwrap(api.POST("/api/v1/providers/{provider_id}/health-checks", { params }))}
            onDone={(job) => void navigate(`/jobs/${job.id}`)}
          />
        )}
      </div>
    </Panel>
  );
}

function limits(s: Setting): string {
  const parts = [
    s.rate_limit_per_sec === null ? null : `${s.rate_limit_per_sec} requests per second`,
    s.daily_quota === null ? null : `${s.daily_quota} requests per day`,
    s.timeout_ms === null ? null : `${s.timeout_ms} ms per request`,
  ];
  return parts.filter(Boolean).join(", ");
}

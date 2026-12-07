import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { save } from "@tauri-apps/plugin-dialog";
import {
  Ban,
  Check,
  Copy,
  Download,
  KeyRound,
  Pause,
  Play,
  RefreshCw,
  ScanSearch,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { locale, t } from "../i18n";
import { usePageVisible } from "../visibility";
import {
  Empty,
  Modal,
  Setting,
  Toggle,
  type Perform,
} from "../components/common";
import {
  describeRewrite,
  isRejectAction,
  moduleLabel,
  rewriteActionLabel,
  RewritePanel,
} from "../features/Rewrite";
import {
  bytes,
  type AdblockStatus,
  type BodyView,
  type CustomRules,
  type MitmInfo,
  type MitmSettings,
  type RequestDetail,
  type RequestEntry,
  type RewriteStatus,
  type Settings,
} from "../types";

/** Rows the page keeps; the core keeps its own, larger log. */
const ROWS = 5000;
const RENDER_LIMIT = 500;
const POLL_MS = 1500;
const PRETTY_AUTO_LIMIT = 256 * 1024;
const PREVIEW_CHAR_LIMIT = 100_000;

type ParsedUrl = { host: string; rest: string };
type Row = RequestEntry & { key: string; parsedUrl?: ParsedUrl };
type Filter = "all" | "http" | "rewritten" | "rejected" | "connections";
type BlockedSource = "all" | "adblock" | "rewrite" | "rule";
type BlockedItem = {
  key: string;
  source: Exclude<BlockedSource, "all">;
  time: number;
  target: string;
  badge: string;
  detail: string;
  count: number;
  domain?: string;
  url?: string;
  row?: Row;
};

const time = (ms: number) =>
  new Date(ms).toLocaleTimeString(locale(), { hour12: false });
const duration = (ms: number) =>
  ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;

function parseRequestUrl(host: string, url: string): ParsedUrl {
  try {
    const parsed = new URL(url);
    return { host: parsed.host, rest: parsed.pathname + parsed.search };
  } catch {
    return { host, rest: url };
  }
}

function isRewritten(row: RequestEntry) {
  return Boolean(row.http?.rewrite || row.rule === "Module(REJECT)");
}

function matches(row: Row, filter: Filter, words: string[]) {
  if (filter === "http" && row.status !== "http") return false;
  if (filter === "rewritten" && !isRewritten(row)) return false;
  if (filter === "rejected" && row.status !== "rejected") return false;
  if (filter === "connections" && row.status !== "closed") return false;
  if (!words.length) return true;
  const text =
    `${row.host} ${row.http?.url ?? ""} ${row.rule} ${row.chain} ${row.http?.contentType ?? ""} ${row.http?.rewrite ?? ""}`.toLowerCase();
  return words.every((word) => text.includes(word));
}

export function RequestsPage({
  running,
  settings,
  perform,
  confirm,
  initialFilter,
}: {
  running: boolean;
  settings: Settings;
  perform: Perform;
  confirm: (modal: React.ReactNode) => void;
  initialFilter?: { filter: Filter; seq: number };
}) {
  const [rows, setRows] = useState<Row[]>([]);
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<Filter>(initialFilter?.filter ?? "all");
  const [blockedSource, setBlockedSource] = useState<BlockedSource>("all");
  const [query, setQuery] = useState("");
  const [failed, setFailed] = useState(false);
  const [selected, setSelected] = useState<Row | null>(null);
  const [adblock, setAdblock] = useState<AdblockStatus | null>(null);
  const [rewrite, setRewrite] = useState<RewriteStatus | null>(null);
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);
  const cursor = useRef(0);
  const generation = useRef(0);
  const shown = usePageVisible();

  useEffect(() => {
    if (initialFilter && initialFilter.seq > 0) {
      setFilter(initialFilter.filter);
    }
  }, [initialFilter]);

  const fetchNew = useCallback(async () => {
    // A full log arrives in pages of 1000.
    for (let page = 0; page < 8; page++) {
      const result = await invoke<{ requests: RequestEntry[]; next: number }>(
        "requests",
        { after: cursor.current },
      );
      if (result.next < cursor.current) {
        // The core restarted: its ids start over. Keep what is shown.
        generation.current += 1;
        cursor.current = 0;
        continue;
      }
      cursor.current = result.next;
      if (result.requests.length) {
        const prefix = `${generation.current}:`;
        const added: Row[] = result.requests.map((r) => ({
          ...r,
          key: prefix + r.id,
          parsedUrl: r.http ? parseRequestUrl(r.host, r.http.url) : undefined,
        }));
        setRows((current) => {
          const next = current.concat(added);
          return next.length > ROWS ? next.slice(next.length - ROWS) : next;
        });
      }
      if (result.requests.length < 1000) break;
    }
  }, []);

  useEffect(() => {
    if (!running || !shown || paused) return;
    let alive = true;
    const tick = () =>
      void fetchNew()
        .then(() => alive && setFailed(false))
        .catch(() => alive && setFailed(true));
    tick();
    const timer = window.setInterval(tick, POLL_MS);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [running, shown, paused, fetchNew]);

  useEffect(() => {
    if (!running) {
      setAdblock(null);
      setRewrite(null);
      return;
    }
    if (!shown || paused) return;
    let alive = true;
    const loadStats = () => {
      void invoke<AdblockStatus>("adblock_status")
        .then((next) => alive && setAdblock(next))
        .catch(() => alive && setAdblock(null));
      void invoke<RewriteStatus>("rewrite_status")
        .then((next) => alive && setRewrite(next))
        .catch(() => alive && setRewrite(null));
    };
    loadStats();
    const timer = window.setInterval(loadStats, 3000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [running, shown, paused]);

  const blockedItems = useMemo(() => {
    const items: BlockedItem[] = [];
    if (adblock?.enabled) {
      for (const item of adblock.recent) {
        items.push({
          key: `adblock:${item.domain}:${item.via}`,
          source: "adblock",
          time: item.time * 1000,
          target: item.domain,
          badge: t("去广告"),
          detail: item.via === "dns" ? "DNS" : t("连接"),
          count: item.count ?? 1,
          domain: item.domain,
        });
      }
    }
    if (rewrite?.enabled) {
      for (const hit of rewrite.recent) {
        if (!isRejectAction(hit.action)) continue;
        items.push({
          key: `rewrite:${hit.module}:${hit.action}:${hit.url}`,
          source: "rewrite",
          time: hit.time * 1000,
          target: hit.url,
          badge: rewriteActionLabel(hit.action),
          detail: `${moduleLabel(hit.module)} · ${hit.action}`,
          count: hit.count ?? 1,
          url: hit.url,
        });
      }
    }
    const rules = new Map<string, BlockedItem>();
    for (const row of rows) {
      if (row.status !== "rejected") continue;
      if (adblock?.enabled && row.rule.startsWith("Adblock")) continue;
      if (rewrite?.enabled && row.rule === "Module(REJECT)") continue;
      const groupKey = `${row.host}|${row.rule}`;
      const existing = rules.get(groupKey);
      if (existing) {
        existing.count += 1;
        if (row.time >= existing.time) {
          existing.time = row.time;
          existing.row = row;
        }
      } else {
        rules.set(groupKey, {
          key: `rule:${groupKey}`,
          source: "rule",
          time: row.time,
          target: row.host,
          badge: t("规则拦截"),
          detail: `${row.rule} · ${row.network.toUpperCase()}`,
          count: 1,
          row,
        });
      }
    }
    items.push(...rules.values());
    items.sort((a, b) => b.time - a.time);
    return items;
  }, [adblock, rewrite, rows]);

  const blockedCounts = useMemo(() => {
    let adblockCount = 0;
    let rewriteCount = 0;
    let ruleCount = 0;
    for (const item of blockedItems) {
      if (item.source === "adblock") adblockCount += 1;
      else if (item.source === "rewrite") rewriteCount += 1;
      else ruleCount += 1;
    }
    return {
      all: blockedItems.length,
      adblock: adblockCount,
      rewrite: rewriteCount,
      rule: ruleCount,
    };
  }, [blockedItems]);

  const visibleBlocked = useMemo(() => {
    const q = query.trim().toLowerCase();
    const words = q ? q.split(/\s+/) : [];
    return blockedItems.filter((item) => {
      if (blockedSource !== "all" && item.source !== blockedSource) return false;
      if (!words.length) return true;
      const text = `${item.target} ${item.badge} ${item.detail}`.toLowerCase();
      return words.every((word) => text.includes(word));
    });
  }, [blockedItems, blockedSource, query]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const words = q ? q.split(/\s+/) : [];
    const list: Row[] = [];
    for (let i = rows.length - 1; i >= 0; i--) {
      const row = rows[i];
      if (matches(row, filter, words)) list.push(row);
    }
    return list;
  }, [rows, filter, query]);
  const counts = useMemo(() => {
    let http = 0;
    let rewritten = 0;
    let connections = 0;
    for (const row of rows) {
      if (row.status === "http") http += 1;
      else if (row.status === "closed") connections += 1;
      if (isRewritten(row)) rewritten += 1;
    }
    return {
      all: rows.length,
      http,
      rewritten,
      rejected: blockedItems.length,
      connections,
    };
  }, [rows, blockedItems.length]);

  const allowAdblock = (domain: string) => {
    if (settings.overrides.adblock?.allow.includes(domain)) return;
    void perform(
      () => invoke("allow_adblock_domain", { domain }),
      t("已放行 {domain}", { domain }),
    );
  };

  const copyUrl = (url: string) => {
    void navigator.clipboard?.writeText(url).then(() => {
      setCopiedUrl(url);
      window.setTimeout(() => {
        setCopiedUrl((current) => (current === url ? null : current));
      }, 1500);
    });
  };

  const block = (host: string) =>
    confirm(
      <BlockConfirm
        host={host}
        perform={perform}
        onClose={() => confirm(null)}
      />,
    );

  return (
    <>
      <MitmPanel running={running} settings={settings} perform={perform} />
      {running && (
        <RewritePanel
          perform={perform}
          externalStatus={rewrite}
          onOpenBlocked={() => setFilter("rejected")}
        />
      )}
      {!running ? (
        <Empty
          icon={<ScanSearch />}
          title={t("未连接")}
          text={t("连接后记录经过代理的请求。")}
        />
      ) : (
        <>
          <div className="toolbar">
            <div>
              <div className="segmented" role="group" aria-label={t("筛选")}>
                {(
                  [
                    ["all", t("全部")],
                    ["http", "HTTP"],
                    ...(settings.overrides.rewrite?.enabled || counts.rewritten
                      ? ([["rewritten", t("已重写")]] as [Filter, string][])
                      : []),
                    ["rejected", t("已拦截")],
                    ["connections", t("连接")],
                  ] as [Filter, string][]
                ).map(([id, label]) => (
                  <button
                    key={id}
                    aria-pressed={filter === id}
                    className={filter === id ? "selected" : ""}
                    onClick={() => setFilter(id)}
                  >
                    {label}
                    <span className="segment-count">{counts[id]}</span>
                  </button>
                ))}
              </div>
              <label className="search">
                <Search size={16} />
                <input
                  placeholder={t("搜索域名、URL 或规则")}
                  aria-label={t("搜索请求")}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
            </div>
            <div className="requests-actions">
              <button
                className="button secondary"
                onClick={() => setPaused((p) => !p)}
              >
                {paused ? <Play size={15} /> : <Pause size={15} />}
                {paused ? t("继续") : t("暂停")}
              </button>
              <button
                className="button secondary"
                disabled={!rows.length}
                title={t(
                  "HAR 含请求和返回内容，可用 Charles、Proxyman 或浏览器开发者工具打开；CSV 含全部记录，可用 Excel 打开",
                )}
                onClick={() =>
                  void perform(async () => {
                    const stamp = new Date()
                      .toISOString()
                      .slice(0, 19)
                      .replace(/[-:T]/g, "");
                    const path = await save({
                      defaultPath: `clyntis-requests-${stamp}.har`,
                      filters: [
                        {
                          name: t("HAR（HTTP 请求和内容）"),
                          extensions: ["har"],
                        },
                        { name: t("CSV（全部记录）"), extensions: ["csv"] },
                      ],
                    });
                    if (path) await invoke("export_requests", { path });
                  }, t("已导出"))
                }
              >
                <Download size={15} />
                {t("导出")}
              </button>
              <button
                className="button secondary"
                disabled={!rows.length}
                onClick={() =>
                  void perform(async () => {
                    await invoke("clear_requests");
                    setRows([]);
                  })
                }
              >
                <Trash2 size={15} />
                {t("清空")}
              </button>
            </div>
          </div>
          {failed && (
            <p className="inline-error" role="alert">
              {t("刷新失败，正在重试。")}
            </p>
          )}
          {filter === "rejected" ? (
            <>
              <div className="toolbar">
                <div
                  className="segmented"
                  role="group"
                  aria-label={t("拦截来源")}
                >
                  {(
                    [
                      ["all", t("全部")],
                      ["adblock", t("去广告")],
                      ["rewrite", t("重写拦截")],
                      ["rule", t("规则拦截")],
                    ] as [BlockedSource, string][]
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      aria-pressed={blockedSource === id}
                      className={blockedSource === id ? "selected" : ""}
                      onClick={() => setBlockedSource(id)}
                    >
                      {label}
                      <span className="segment-count">{blockedCounts[id]}</span>
                    </button>
                  ))}
                </div>
              </div>
              <div className="panel peer-list">
                {!visibleBlocked.length ? (
                  <div className="peer-row muted">
                    {blockedItems.length ? t("无匹配结果") : t("暂无拦截记录")}
                  </div>
                ) : (
                  visibleBlocked.slice(0, RENDER_LIMIT).map((item) => {
                    const allowed =
                      item.domain != null &&
                      settings.overrides.adblock?.allow.includes(item.domain);
                    return (
                      <div className="peer-row" key={item.key}>
                        <span className="action-badge reject">{item.badge}</span>
                        <span className="peer-name">
                          <strong className="mono">{item.target}</strong>
                          <small>
                            {time(item.time)} · {item.detail}
                          </small>
                        </span>
                        {item.count > 1 && (
                          <span className="peer-path">×{item.count}</span>
                        )}
                        {item.source === "adblock" &&
                          item.domain &&
                          (allowed ? (
                            <span className="peer-path direct">
                              {t("已放行")}
                            </span>
                          ) : (
                            <button
                              className="text-button"
                              onClick={() => allowAdblock(item.domain!)}
                            >
                              {t("放行")}
                            </button>
                          ))}
                        {item.source === "rewrite" && item.url && (
                          <button
                            className="text-button"
                            onClick={() => copyUrl(item.url!)}
                            aria-label={t("复制目标 {url}", { url: item.url })}
                          >
                            {copiedUrl === item.url ? (
                              <Check size={13} />
                            ) : (
                              <Copy size={13} />
                            )}
                            {copiedUrl === item.url ? t("已复制") : t("复制")}
                          </button>
                        )}
                        {item.source === "rule" && item.row && (
                          <button
                            className="text-button"
                            onClick={() => setSelected(item.row!)}
                          >
                            {t("详情")}
                          </button>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
              <p className="small muted table-note">
                {visibleBlocked.length > RENDER_LIMIT
                  ? t("显示最近 500 条，共 {count} 条", {
                      count: visibleBlocked.length,
                    })
                  : t("{count} 条记录", { count: visibleBlocked.length })}
              </p>
            </>
          ) : (
            <>
              <div className="panel table-wrap">
                <table className="connection-table requests-table">
                  <thead>
                    <tr>
                      <th>{t("时间")}</th>
                      <th>{t("请求")}</th>
                      <th>{t("状态")}</th>
                      <th>{t("规则 / 代理")}</th>
                      <th className="num">{t("大小")}</th>
                      <th className="num">{t("耗时")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.slice(0, RENDER_LIMIT).map((row) => (
                      <RequestRow
                        key={row.key}
                        row={row}
                        onOpen={setSelected}
                      />
                    ))}
                  </tbody>
                </table>
                {!visible.length && (
                  <div className="table-empty">
                    {rows.length ? t("无匹配结果") : t("暂无请求")}
                  </div>
                )}
              </div>
              <p className="small muted table-note">
                {visible.length > RENDER_LIMIT
                  ? t("显示最近 500 条，共 {count} 条", {
                      count: visible.length,
                    })
                  : t("{count} 条记录", { count: visible.length })}
              </p>
            </>
          )}
        </>
      )}
      {selected && (
        <RequestModal
          row={selected}
          current={selected.key.startsWith(`${generation.current}:`)}
          onBlock={block}
          onClose={() => setSelected(null)}
        />
      )}
    </>
  );
}

const RequestRow = memo(function RequestRow({
  row,
  onOpen,
}: {
  row: Row;
  onOpen: (row: Row) => void;
}) {
  const http = row.http;
  const rewriteInfo = describeRewrite(http?.rewriteActions, http?.rewrite);
  const parsedUrl = useMemo(
    () =>
      http ? (row.parsedUrl ?? parseRequestUrl(row.host, http.url)) : null,
    [http, row.parsedUrl, row.host],
  );
  let kind: string;
  let target: React.ReactNode;
  let state: React.ReactNode;
  if (http && parsedUrl) {
    kind = http.method;
    target = (
      <>
        <strong>{parsedUrl.host}</strong>
        <span className="muted">{parsedUrl.rest}</span>
      </>
    );
    state = http.error ? (
      <span className="danger-text">{http.status ?? t("失败")}</span>
    ) : (
      <>
        <span className={(http.status ?? 0) >= 400 ? "danger-text" : ""}>
          {http.status ?? "—"}
        </span>
        {http.answered && (
          <span className="local-mock-tag">
            {rewriteInfo?.reject ? t("本地拦截") : t("本地响应")}
          </span>
        )}
      </>
    );
  } else {
    kind = row.network.toUpperCase();
    target = (
      <>
        <strong>{row.host}</strong>
        <span className="muted">:{row.port}</span>
      </>
    );
    state =
      row.status === "rejected" ? (
        <span className="danger-text">{t("已拦截")}</span>
      ) : row.requests ? (
        <span className="muted">
          {t("{count} 个请求", { count: row.requests })}
        </span>
      ) : (
        <span className="muted">{row.reason ?? t("已关闭")}</span>
      );
  }
  return (
    <tr
      className={`request-row ${row.status}`}
      tabIndex={0}
      onClick={() => onOpen(row)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen(row);
        }
      }}
    >
      <td className="muted">{time(row.time)}</td>
      <td className="request-target">
        <span className="tiny-tag">
          {http?.decrypted ? `${kind} 🔓` : kind}
        </span>
        <span className="request-url">{target}</span>
        {rewriteInfo && (
          <span
            className={`action-badge ${rewriteInfo.kind}`}
            title={http?.rewrite}
          >
            {rewriteInfo.label
              ? t("已重写 · {action}", { action: rewriteInfo.label })
              : t("已重写")}
          </span>
        )}
        {!http && row.rule === "Module(REJECT)" && (
          <span className="action-badge reject" title={row.rule}>
            {t("模块域名拦截")}
          </span>
        )}
      </td>
      <td>{state}</td>
      <td className="muted request-route">
        {row.rule} → {row.chain}
      </td>
      <td className="num">
        {bytes(http ? http.responseSize : row.download + row.upload)}
      </td>
      <td className="num muted">
        {row.status === "rejected" ? "—" : duration(row.duration)}
      </td>
    </tr>
  );
});

function BodyBlock({ body }: { body?: BodyView }) {
  const rawText = body?.text;
  const [pretty, setPretty] = useState(
    () => (rawText?.length ?? 0) <= PRETTY_AUTO_LIMIT,
  );
  useEffect(() => {
    setPretty((rawText?.length ?? 0) <= PRETTY_AUTO_LIMIT);
  }, [rawText]);
  const { preview, displayTruncated, totalChars } = useMemo(() => {
    if (rawText === undefined) {
      return { preview: undefined, displayTruncated: false, totalChars: 0 };
    }
    let text = rawText;
    if (pretty) {
      try {
        text = JSON.stringify(JSON.parse(text), null, 2);
      } catch {
        /* not JSON */
      }
    }
    if (text.length > PREVIEW_CHAR_LIMIT) {
      return {
        preview: text.slice(0, PREVIEW_CHAR_LIMIT),
        displayTruncated: true,
        totalChars: text.length,
      };
    }
    return { preview: text, displayTruncated: false, totalChars: text.length };
  }, [rawText, pretty]);
  if (!body || body.size === 0)
    return <p className="muted small">{t("无内容")}</p>;
  const truncationNote = displayTruncated
    ? t("仅显示前 {shown} 个字符（共 {total} 个字符）", {
        shown: PREVIEW_CHAR_LIMIT,
        total: totalChars,
      })
    : null;
  return (
    <div className="body-block">
      <p className="muted small">
        {bytes(body.size)}
        {body.decoded && ` · ${t("已解压")}`}
        {body.truncated && ` · ${t("只保留了开头部分")}`}
        {truncationNote && ` · ${truncationNote}`}
        {rawText !== undefined && (
          <button className="text-button" onClick={() => setPretty((p) => !p)}>
            {pretty ? t("原文") : t("格式化")}
          </button>
        )}
      </p>
      <pre>
        {preview !== undefined
          ? truncationNote
            ? `${preview}\n…\n[${truncationNote}]`
            : preview
          : `${t("二进制内容（base64）")}\n${(body.base64 ?? "").slice(0, 20000)}`}
      </pre>
    </div>
  );
}

function Headers({ list }: { list?: [string, string][] }) {
  if (!list?.length) return <p className="muted small">{t("无")}</p>;
  return (
    <dl className="header-list">
      {list.map(([name, value], index) => (
        <div key={index}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function RequestModal({
  row,
  current,
  onBlock,
  onClose,
}: {
  row: Row;
  current: boolean;
  onBlock: (host: string) => void;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<RequestDetail | null>(null);
  const [missing, setMissing] = useState(false);
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!row.http) return;
    if (!current) {
      setMissing(true);
      return;
    }
    void invoke<RequestDetail>("request_detail", { id: row.id })
      .then(setDetail)
      .catch(() => setMissing(true));
  }, [row, current]);
  const http = row.http;
  const rewriteInfo = describeRewrite(http?.rewriteActions, http?.rewrite);
  const copy = (text: string) =>
    void navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  return (
    <Modal
      title={http ? `${http.method} ${row.host}` : `${row.host}:${row.port}`}
      onClose={onClose}
      wide
    >
      <div className="request-detail">
        {http && <p className="request-full-url">{http.url}</p>}
        <dl className="detail-list">
          <div>
            <dt>{t("时间")}</dt>
            <dd>{new Date(row.time).toLocaleString(locale())}</dd>
          </div>
          <div>
            <dt>{t("规则")}</dt>
            <dd>
              {row.rule} → {row.chain}
            </dd>
          </div>
          {row.source && (
            <div>
              <dt>{t("来源")}</dt>
              <dd>{row.source}</dd>
            </div>
          )}
          {http?.status !== undefined && (
            <div>
              <dt>{t("状态码")}</dt>
              <dd>
                {http.status}
                {http.answered && (
                  <span className="local-mock-tag">
                    {rewriteInfo?.reject ? t("本地拦截") : t("本地响应")}
                  </span>
                )}
              </dd>
            </div>
          )}
          {http?.contentType && (
            <div>
              <dt>{t("内容类型")}</dt>
              <dd>{http.contentType}</dd>
            </div>
          )}
          {http?.rewrite && (
            <div>
              <dt>{t("重写")}</dt>
              <dd>
                {rewriteInfo ? (
                  <span className={`action-badge ${rewriteInfo.kind}`}>
                    {http.rewrite}
                  </span>
                ) : (
                  http.rewrite
                )}
              </dd>
            </div>
          )}
          {(http?.error || row.reason) && (
            <div>
              <dt>{t("结束原因")}</dt>
              <dd>{http?.error ?? row.reason}</dd>
            </div>
          )}
          {row.status !== "rejected" && (
            <div>
              <dt>{t("耗时")}</dt>
              <dd>{duration(row.duration)}</dd>
            </div>
          )}
        </dl>
        <div className="modal-actions request-detail-actions">
          {http && (
            <button className="button secondary" onClick={() => copy(http.url)}>
              <Copy size={15} />
              {copied ? t("已复制") : t("复制 URL")}
            </button>
          )}
          {row.chain !== "REJECT" && (
            <button className="button danger" onClick={() => onBlock(row.host)}>
              <Ban size={15} />
              {t("屏蔽此域名")}
            </button>
          )}
        </div>
        {http && missing && (
          <p className="muted small">
            {t("内核已重启或记录已被清理，详情不可用。")}
          </p>
        )}
        {detail && (
          <>
            <h4>{t("请求头")}</h4>
            <Headers list={detail.requestHeaders} />
            <h4>{t("请求内容")}</h4>
            <BodyBlock body={detail.requestBody} />
            <h4>{t("响应头")}</h4>
            <Headers list={detail.responseHeaders} />
            <h4>{t("响应内容")}</h4>
            <BodyBlock body={detail.responseBody} />
          </>
        )}
      </div>
    </Modal>
  );
}

function BlockConfirm({
  host,
  perform,
  onClose,
}: {
  host: string;
  perform: Perform;
  onClose: () => void;
}) {
  const [suffix, setSuffix] = useState(false);
  const rule = `${suffix ? "DOMAIN-SUFFIX" : "DOMAIN"},${host},REJECT`;
  return (
    <Modal title={t("屏蔽此域名")} onClose={onClose}>
      <p className="small">{t("将添加自定义规则，内核会重新启动以应用：")}</p>
      <pre className="rule-preview">{rule}</pre>
      <label className="rule-check">
        <input
          type="checkbox"
          checked={suffix}
          onChange={(e) => setSuffix(e.target.checked)}
        />
        {t("同时屏蔽它的子域名")}
      </label>
      <div className="modal-actions">
        <button className="button secondary" onClick={onClose}>
          {t("取消")}
        </button>
        <button
          className="button danger"
          onClick={() => {
            onClose();
            void perform(
              async () => {
                const current = await invoke<CustomRules>("custom_rules");
                if (current.rules.includes(rule)) return;
                await invoke("save_custom_rules", {
                  rules: [rule, ...current.rules],
                });
              },
              t("已屏蔽 {host}", { host }),
            );
          }}
        >
          {t("屏蔽")}
        </button>
      </div>
    </Modal>
  );
}

function MitmPanel({
  running,
  settings,
  perform,
}: {
  running: boolean;
  settings: Settings;
  perform: Perform;
}) {
  const mitm = settings.overrides.mitm ?? { enable: false, hostnames: [] };
  const [info, setInfo] = useState<MitmInfo | null>(null);
  const [open, setOpen] = useState(false);
  const [hosts, setHosts] = useState(mitm.hostnames.join("\n"));
  const saved = mitm.hostnames.join("\n");
  useEffect(() => setHosts(saved), [saved]);
  const load = useCallback(
    () =>
      void invoke<MitmInfo>("mitm_info")
        .then(setInfo)
        .catch(() => setInfo(null)),
    [],
  );
  const shown = usePageVisible();
  useEffect(() => {
    load();
    if (!shown || !open) return;
    const timer = window.setInterval(load, 10000);
    return () => window.clearInterval(timer);
  }, [load, shown, open, running]);
  const update = (next: MitmSettings) =>
    perform(async () => {
      await invoke("save_settings", {
        settings: {
          ...settings,
          overrides: { ...settings.overrides, mitm: next },
        },
      });
      load();
    });
  const list = (text: string) =>
    text
      .split(/[\n,]/)
      .map((h) => h.trim())
      .filter(Boolean);
  const action = (command: string, success?: string) =>
    void perform(async () => {
      await invoke(command);
      load();
    }, success);
  const ca = info?.ca;
  const core = info?.core;
  const status = !mitm.enable
    ? t("未开启")
    : !ca
      ? t("需要先生成证书")
      : core?.error
        ? core.error
        : !info?.trusted
          ? t("证书未被系统信任")
          : !mitm.hostnames.length && !settings.overrides.rewrite?.enabled
            ? t("还没有填写要解密的域名")
            : t("已开启");
  return (
    <section className="panel mitm-panel">
      <div className="panel-title">
        <h3>
          <KeyRound size={15} /> {t("HTTPS 解密")}
        </h3>
        <div className="mitm-title-actions">
          <span
            className={`small ${mitm.enable && ca && info?.trusted && !core?.error ? "" : "muted"}`}
          >
            {status}
          </span>
          <Toggle
            checked={mitm.enable}
            label={t("HTTPS 解密")}
            onChange={(enable) =>
              void perform(async () => {
                // Turning it on the first time makes the certificate too.
                if (enable && info && !info.ca)
                  await invoke("generate_mitm_ca");
                await update({ ...mitm, enable });
              })
            }
          />
          <button className="text-button" onClick={() => setOpen((o) => !o)}>
            {open ? t("收起") : t("设置")}
          </button>
        </div>
      </div>
      {open && (
        <div className="mitm-body">
          <p className="muted small">
            {t(
              "对下面列出的域名做中间人解密，记录完整的 URL、请求头和内容。需要先生成证书并让系统信任它。使用证书固定（pinning）的应用会拒绝解密，这些域名会自动改为直接转发。只在分析时开启，用完关掉。",
            )}
          </p>
          <Setting
            label={t("CA 证书")}
            text={
              ca
                ? `${ca.name} · SHA-256 ${ca.fingerprint.slice(0, 23)}…`
                : t("还没有证书")
            }
          >
            <div className="service-actions">
              {ca && (
                <span
                  className={`tiny-tag ${info?.trusted ? "" : "danger-text"}`}
                >
                  {info?.trusted ? t("已信任") : t("未信任")}
                </span>
              )}
              <button
                className="button secondary"
                onClick={() => action("generate_mitm_ca", t("已生成新证书"))}
              >
                <RefreshCw size={15} />
                {ca ? t("重新生成") : t("生成证书")}
              </button>
              {ca && !info?.trusted && (
                <button
                  className="button"
                  onClick={() =>
                    action("trust_mitm_ca", t("证书已加入系统信任"))
                  }
                >
                  <ShieldCheck size={15} />
                  {t("安装并信任")}
                </button>
              )}
              {ca && (
                <button
                  className="button secondary"
                  onClick={() =>
                    void perform(async () => {
                      const path = await save({
                        defaultPath: "clyntis-ca.crt",
                        filters: [
                          { name: "Certificate", extensions: ["crt", "pem"] },
                        ],
                      });
                      if (path) await invoke("export_mitm_ca", { path });
                    })
                  }
                >
                  <Download size={15} />
                  {t("导出")}
                </button>
              )}
            </div>
          </Setting>
          <div className="mitm-hosts">
            <label className="field">
              <span>{t("解密的域名（每行一个）")}</span>
              <textarea
                rows={4}
                spellCheck={false}
                value={hosts}
                placeholder={"*.biliapi.net\napi.example.com\n-*.apple.com"}
                onChange={(e) => setHosts(e.target.value)}
              />
            </label>
            <p className="muted small">
              {t(
                "* 匹配任意字符，以 - 开头表示排除。填 * 会解密所有 HTTPS 流量，不建议长期使用。",
              )}
            </p>
            <div className="modal-actions">
              <button
                className="button"
                disabled={list(hosts).join("\n") === saved}
                onClick={() => void update({ ...mitm, hostnames: list(hosts) })}
              >
                {t("保存")}
              </button>
            </div>
          </div>
          <Setting
            label={t("宽松校验服务器证书")}
            text={t(
              "部分 App 接受域名不完全匹配的证书，如用 *.example.com 访问 a.b.example.com。开启后这类服务器也会解密；证书本身不可信的仍直接转发。立即生效。",
            )}
          >
            <Toggle
              checked={!!mitm.lenientUpstream}
              label={t("宽松校验服务器证书")}
              onChange={(lenientUpstream) =>
                void update({ ...mitm, lenientUpstream })
              }
            />
          </Setting>
          <Setting
            label={t("强制 QUIC 回退到 TCP")}
            text={t(
              "拒绝命中解密名单域名的 QUIC（UDP 443）连接，促使支持回退的浏览器或 App 改用 TCP 以便解密；不回退的 App 可能因此无法连接。默认关闭，立即生效。",
            )}
          >
            <Toggle
              checked={!!mitm.quicFallback}
              label={t("强制 QUIC 回退到 TCP")}
              onChange={(quicFallback) =>
                void update({ ...mitm, quicFallback })
              }
            />
          </Setting>
          {!!core?.bypassed.length && (
            <div className="mitm-bypassed">
              <div className="panel-title">
                <span className="small">
                  {t(
                    "无法解密、已改为直接转发的域名（App 不接受证书，或服务器证书校验不通过）",
                  )}
                </span>
                <button
                  className="text-button"
                  onClick={() => action("clear_mitm_bypass")}
                >
                  {t("重试这些域名")}
                </button>
              </div>
              <p className="muted small">{core.bypassed.join("、")}</p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

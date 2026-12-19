# Case assistant

Open a case, choose **Assistant**, select a question and press **Search case**. An empty search lists matching records. Enter a text fragment, timestamp or record ID to narrow the list. Searches are literal and case-insensitive. They do not run commands, interpret instructions, resolve URLs or use a model.

By default search covers the ten newest requests in the current case. Paste an investigation ID to search a single older request. **Coverage gaps** uses the same classification, integrity and specialist completion rules as the Investigation Manager. A gap cites the affected evidence ID within its investigation. **Case hunts** searches the whole case separately under hunt permissions. It includes title, hypothesis, state, last run outcome and conclusion, with links to the hunt. Individual hunt matches and notes are outside this search. Requests without recorded results count toward that window. Results can include completed, failed and partial investigations. The panel shows up to 30 excerpts in request and category order. It searches complete titles and details, so a match can be outside the displayed excerpt. Follow **Open investigation** to check the source. A search miss cannot establish that an event did not occur. Timeline results include unplaced events. A hypothesis remains a hypothesis.

The public website assistant is a different service. Never enter case information in the website chat.

## Administration and model access

Inference is off by default. Configure the same server secret box used for MFA and protect its key separately from backups of the data directory. Use the administrator AI page over TLS. Select a provider, enter a model identifier and supply a fresh key in the password field for hosted inference. Confirm replacement and save. This replaces the entire deployment setting. A saved setting indicates storage only. Verify model availability with a synthetic case first.

The API encrypts the configuration in assistant.enc. Reads expose only provider, model and configuration flags. Never paste credentials into a model identifier. Rotate a key by saving a replacement and revoking the old credential at the provider. Disable model access to override the environment fallback. An unreadable encrypted file blocks inference. Restore the matching secret box or replace the setting. Use a shared configuration directory and the same secret box across API replicas.

Hosted choices are OpenAI (api.openai.com), xAI (api.x.ai) and Anthropic (api.anthropic.com), over HTTPS with a twelve-second socket timeout. Limit outbound traffic to the selected service. Check retention, residency and costs before approving any request. Some models may reject these message or token parameters. No retries or automatic provider switching occur.

## Local recommendations

Only enable this in a deployment where the operator controls both the API and the local inference service. Start an independently installed OpenAI-compatible server on the API host's loopback address, port 8080, serving POST /v1/chat/completions. In a container, loopback refers to that container. Ensure that the server runs locally, cannot forward prompts elsewhere and is isolated from untrusted users. Do not expose the port publicly.

Select Local and save a model name. As a fallback on deployments without a saved setting, set RAVNIR_LOCAL_CHAT_MODEL in the API process to a loaded model name containing only letters, digits, underscores, periods, colons and hyphens, up to 96 characters. Restart the API. Unset the variable and restart to disable. Model names starting with sk- or xai- are reserved. Local mode accepts no credential or URL. The adapter ignores proxy settings and refuses redirects. It has an eight-second socket timeout and a 16 KiB response limit.

Only the case creator can choose **Allow once** after a search. Each click performs a fresh search and permits one request to the named model for that case. Membership alone does not grant this right. A different model name requires new consent. The audit records consent before inference and records the outcome, SHA-256 of the serialized messages and valid token counts when provided. Search text and prompt contents stay out of the audit.

The model receives a fixed goal list and ordered categories, normalized severity bands and registered specialist IDs. No filenames, case IDs, record IDs, raw files, extracted strings, search terms or credentials enter the prompt. The only accepted response is a known goal and one valid row index. The service supplies the citation. This is a coarse routing suggestion, not a forensic conclusion. Review the cited record, then explicitly choose a goal and preview it under Investigations. No suggestion creates a task or changes a report.

## External forensic tools

In **Verifier & Advisor**, use **Forensic handoff** on an investigation with classified, available evidence. A Wireshark reference JSON lists the capture and hash. Where TShark recorded numeric first frames, the file includes a display filter. Open a verified working copy of the original capture and apply the filter there. Frame numbers depend on the original ordering. The list contains examples, not every matching packet. No capture bytes are exported.

The Autopsy JSON is a checklist of disk and filesystem images with hashes, sizes and evidence IDs for manual source selection. It is not an Autopsy case file. For the reverse direction choose **Evidence → Evidence origin**, select a CSV or body file export, enter acquisition details and ingest. The operator's label is recorded with the upload. The original export is hashed and stored without promoting rows to findings. Neither application is bundled or launched.

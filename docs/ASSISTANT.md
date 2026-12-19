# Case assistant

Open a case, choose **Assistant**, select a question and press **Search case**. An empty search lists matching records. Enter a text fragment, timestamp or record ID to narrow the list. Searches are literal and case-insensitive. They do not run commands, interpret instructions, resolve URLs or use a model.

Search covers the ten newest requests in the current case. Requests without recorded results count toward that window. Results can include completed, failed and partial investigations. The panel shows up to 30 excerpts in request and category order. It searches complete titles and details, so a match can be outside the displayed excerpt. Follow **Open investigation** to check the source. A search miss cannot establish that an event did not occur. Timeline results include unplaced events. A hypothesis remains a hypothesis.

The public website assistant is a different service. Never enter case information in the website chat.

## Optional local goal recommendations

Only enable this in a deployment where the operator controls both the API and the local inference service. Start an independently installed OpenAI-compatible server on the API host's loopback address, port 8080, serving POST /v1/chat/completions. In a container, loopback refers to that container. Ensure that the server runs locally, cannot forward prompts elsewhere and is isolated from untrusted users. Do not expose the port publicly.

Set RAVNIR_LOCAL_CHAT_MODEL in the API process to a loaded model name containing only letters, digits, underscores, periods, colons and hyphens, up to 96 characters. Restart the API. Unset the variable and restart to disable. No key or URL is accepted from the console. The adapter ignores proxy settings and refuses redirects. It has an eight-second socket timeout and a 16 KiB response limit.

Only the case creator can choose **Allow once** after a search. Each click performs a fresh search and permits one request to the named model for that case. Membership alone does not grant this right. A different model name requires new consent. The audit records consent before inference and records the outcome without the search text.

The model receives a fixed goal list and ordered categories, normalized severity bands and registered specialist IDs. No filenames, case IDs, record IDs, raw files, extracted strings, search terms or credentials enter the prompt. The only accepted response is a known goal and one valid row index. The service supplies the citation. This is a coarse routing suggestion, not a forensic conclusion. Review the cited record, then explicitly choose a goal and preview it under Investigations. No suggestion creates a task or changes a report.

## External forensic tools

In **Verifier & Advisor**, use **Forensic handoff** on an investigation with classified, available evidence. A Wireshark reference JSON lists the capture and hash. Where TShark recorded numeric first frames, the file includes a display filter. Open a verified working copy of the original capture and apply the filter there. Frame numbers depend on the original ordering. The list contains examples, not every matching packet. No capture bytes are exported.

The Autopsy JSON is a checklist of disk and filesystem images with hashes, sizes and evidence IDs for manual source selection. It is not an Autopsy case file. For the reverse direction choose **Evidence → Evidence origin**, select a CSV or body file export, enter acquisition details and ingest. The operator's label is recorded with the upload. The original export is hashed and stored without promoting rows to findings. Neither application is bundled or launched.

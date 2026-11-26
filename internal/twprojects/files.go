package twprojects

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	twapi "github.com/teamwork/twapi-go-sdk"
	"github.com/teamwork/twapi-go-sdk/projects"

	"github.com/teamwork/mcp/pkg/helpers"
	"github.com/teamwork/mcp/pkg/presigned"
	"github.com/teamwork/mcp/pkg/toolsets"
	"github.com/teamwork/mcp/pkg/twctx"
)

// List of methods available in the Teamwork.com MCP service.
//
// The naming convention for methods follows a pattern described here:
// https://github.com/github/github-mcp-server/issues/333
const (
	MethodFileCreate      toolsets.Method = "twprojects-create_file"
	MethodUploadURLCreate toolsets.Method = "twprojects-create_upload_url"
	MethodProjectFileAdd  toolsets.Method = "twprojects-add_project_file"
	MethodFileVersionAdd  toolsets.Method = "twprojects-add_file_version"
	MethodFileGet         toolsets.Method = "twprojects-get_file"
	MethodFileList        toolsets.Method = "twprojects-list_files"
	MethodFileDownload    toolsets.Method = "twprojects-download_file"
	MethodDownloadURLGet  toolsets.Method = "twprojects-get_download_url"
)

// maxAttachmentBytes caps the decoded size of an inline attachment.
//
// The hard ceiling is the HTTP server's maximum request body, which covers the
// whole JSON-RPC envelope: base64 grows by four thirds, so 5 MB of file already
// costs about 6.7 MB on the wire before JSON escaping and the rest of the
// message. Rejecting here rather than at the transport turns an unreadable
// connection reset into a tool result the caller can act on.
//
// In practice the binding limit is far lower. The caller has to emit the base64
// itself, at roughly one output token per three bytes of file, so a megabyte is
// already out of reach. This limit exists to keep the server standing, not to
// describe what is usable.
const maxAttachmentBytes = 5 << 20

// maxFileNameBytes bounds the stored name. Most filesystems stop around 255
// bytes; the extension is preserved when truncating so the file still opens
// with the right application.
const maxFileNameBytes = 200

// attachmentRefsSchema returns the schema for the pending file references
// parameter. The entity is named in the description so the caller knows what it
// is attaching to.
//
// There is no minimum length: a caller that sends an empty array to mean "none"
// gets a no-op rather than a validation failure.
func attachmentRefsSchema(entity string) *jsonschema.Schema {
	return &jsonschema.Schema{
		Description: fmt.Sprintf(
			"References of files to attach to the %s, as returned by %s or %s. Each is \"tf_\" "+
				"followed by a UUID and the file extension, and can only be used once, so reserve "+
				"an upload for each place a file should go. Files are added to whatever is already "+
				"attached; nothing is removed.",
			entity, MethodUploadURLCreate, MethodFileCreate),
		AnyOf: []*jsonschema.Schema{
			{Type: "array", Items: &jsonschema.Schema{Type: "string"}},
			{Type: "null"},
		},
	}
}

// fileCreateResult is what the tool hands back. Reference is the value the
// attachment parameters take.
type fileCreateResult struct {
	Reference string `json:"reference"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Usage     string `json:"usage"`
}

// FileCreate uploads a file to Teamwork.com so that it can be attached to
// something.
func FileCreate(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodFileCreate),
			Description: fmt.Sprintf("Upload short text you are generating yourself, such as a plan, a "+
				"spec or a CSV, so it can be attached to a task, comment or message. Returns a "+
				"single-use reference; pass it in attachment_refs on %s, %s, %s or %s. "+
				"Content is sent inline as base64, which means you have to emit the whole file as text, "+
				"so use %s instead for anything that already exists as a file — it hands back a URL to "+
				"send the bytes to directly, and is the only safe option for a document that must stay "+
				"byte-for-byte identical.",
				MethodTaskCreate, MethodTaskUpdate, MethodCommentCreate, MethodMessageCreate,
				MethodUploadURLCreate),
			Annotations: &mcp.ToolAnnotations{
				Title: "Create File",
				// The contents go straight to storage rather than through the API,
				// but that storage is Teamwork.com's and the file lands in the
				// caller's own account, so the world here is still closed.
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"name": {
						Type:      "string",
						MinLength: new(1),
						Description: "The file name, including its extension, for example \"plan.md\". " +
							"Teamwork.com works out how to display the file from the extension, so a name " +
							"without one is harder to open. Any directory part is removed.",
					},
					"data": {
						Type:      "string",
						MaxLength: new(base64.StdEncoding.EncodedLen(maxAttachmentBytes)),
						Description: fmt.Sprintf("The file content, base64-encoded with the standard "+
							"alphabet. It must decode to between 1 byte and %d bytes.", maxAttachmentBytes),
					},
				},
				Required: []string{"name", "data"},
			},
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}

			var name, data string
			if err := helpers.ParamGroup(arguments,
				helpers.RequiredParam(&name, "name"),
				helpers.RequiredParam(&data, "data"),
			); err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			name, err := sanitizeFileName(name)
			if err != nil {
				return helpers.NewToolResultTextError("invalid name: %s", err.Error()), nil
			}

			// Check the encoded length first: decoding allocates the payload a
			// second time, and there is no reason to pay for that only to reject
			// the result.
			if len(data) > base64.StdEncoding.EncodedLen(maxAttachmentBytes) {
				return helpers.NewToolResultTextError(
					"file is too large: %d base64 characters exceed the %d byte limit on decoded "+
						"content. Upload a smaller file, or split the content across several.",
					len(data), maxAttachmentBytes), nil
			}

			// Not an API failure: the caller supplied malformed base64, so report
			// it as a tool result it can correct rather than as a transport error.
			content, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return helpers.NewToolResultTextError("failed to decode base64 data: %s", err.Error()), nil
			}
			switch {
			case len(content) == 0:
				return helpers.NewToolResultTextError(
					"the data decoded to zero bytes, so there is nothing to upload"), nil
			case len(content) > maxAttachmentBytes:
				return helpers.NewToolResultTextError(
					"file is too large: %d bytes exceed the %d byte limit. Upload a smaller file, "+
						"or split the content across several.",
					len(content), maxAttachmentBytes), nil
			}

			pendingFile, err := projects.PendingFileCreate(ctx, engine,
				projects.NewPendingFileCreateRequest(name, content))
			if err != nil {
				return helpers.HandleAPIError(err, "failed to upload file")
			}

			return helpers.NewToolResultJSON(fileCreateResult{
				Reference: string(pendingFile.Ref),
				Name:      name,
				Size:      int64(len(content)),
				Usage: fmt.Sprintf("Pass %q in attachment_refs on %s, %s, %s or %s.",
					pendingFile.Ref, MethodTaskCreate, MethodTaskUpdate,
					MethodCommentCreate, MethodMessageCreate),
			})
		},
	}
}

// uploadURLCreateResult is what the tool hands back. It is everything the
// caller needs to send the contents itself; nothing further is required of this
// server between the reservation and the attachment.
type uploadURLCreateResult struct {
	Reference string            `json:"reference"`
	Name      string            `json:"name"`
	Size      int64             `json:"size"`
	Method    string            `json:"method"`
	UploadURL string            `json:"upload_url"`
	Headers   map[string]string `json:"headers"`
	ExpiresAt string            `json:"expires_at,omitempty"`
	Usage     string            `json:"usage"`
}

// UploadURLCreate reserves space for a file and hands back where to send it, so
// the contents never pass through this server or the model.
func UploadURLCreate(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodUploadURLCreate),
			Description: fmt.Sprintf("Reserve an upload for a file and get back a short-lived URL to "+
				"send its bytes to, plus a single-use reference. Use this for any file "+
				"that already exists — a PDF, an image, a signed document — because the bytes go straight "+
				"from you to storage and are never read into the conversation. Send the file with the "+
				"returned method and URL, setting exactly the headers returned and no "+
				"authorization of your own. Then pass the reference in attachment_refs on %s, %s, %s or "+
				"%s. Prefer %s only for short text you are generating yourself.",
				MethodTaskCreate, MethodTaskUpdate, MethodCommentCreate, MethodMessageCreate,
				MethodFileCreate),
			Annotations: &mcp.ToolAnnotations{
				Title: "Create Upload URL",
				// Nothing is destroyed by reserving space, and the URL addresses
				// Teamwork.com's own storage for the caller's own account, so the
				// world here is as closed as it is for the upload itself.
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"name": {
						Type:      "string",
						MinLength: new(1),
						Description: "The file name, including its extension, for example \"contract.pdf\". " +
							"Teamwork.com works out how to display the file from the extension, so a name " +
							"without one is harder to open. Any directory part is removed.",
					},
					"size": {
						Type:    "integer",
						Minimum: new(1.0),
						Description: "The exact size of the file in bytes. The reservation is signed against " +
							"this number, so an upload of any other length is rejected.",
					},
				},
				Required: []string{"name", "size"},
			},
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}

			var name string
			var size int64
			if err := helpers.ParamGroup(arguments,
				helpers.RequiredParam(&name, "name"),
				helpers.RequiredNumericParam(&size, "size"),
			); err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			name, err := sanitizeFileName(name)
			if err != nil {
				return helpers.NewToolResultTextError("invalid name: %s", err.Error()), nil
			}
			if size <= 0 {
				return helpers.NewToolResultTextError(
					"size must be greater than zero, so there is something to upload"), nil
			}

			presigned, err := projects.PendingFilePresignedURL(ctx, engine,
				projects.NewPendingFilePresignedURLRequest(name, size))
			if err != nil {
				return helpers.HandleAPIError(err, "failed to reserve the upload")
			}

			// The rules for the PUT come from the SDK rather than from a second
			// guess here: the signature covers the headers it lists, and only the
			// storage service would notice one wrong.
			plan, err := projects.NewPendingFileUploadPlan(presigned.URL, name, "")
			if err != nil {
				return helpers.NewToolResultTextError("failed to describe the upload: %s", err.Error()), nil
			}

			headers := make(map[string]string, len(plan.Headers)+1)
			for key := range plan.Headers {
				headers[key] = plan.Headers.Get(key)
			}
			// Not one of the signed headers, but the storage service rejects a
			// chunked body, so the caller has to send it.
			headers["Content-Length"] = strconv.FormatInt(size, 10)

			result := uploadURLCreateResult{
				Reference: string(presigned.Ref),
				Name:      name,
				Size:      size,
				Method:    plan.Method,
				UploadURL: plan.URL,
				Headers:   headers,
				Usage: fmt.Sprintf("Send the bytes with %s to upload_url using exactly these headers, "+
					"then pass %q in attachment_refs on %s, %s, %s or %s.",
					plan.Method, presigned.Ref, MethodTaskCreate, MethodTaskUpdate,
					MethodCommentCreate, MethodMessageCreate),
			}
			if !plan.ExpiresAt.IsZero() {
				result.ExpiresAt = plan.ExpiresAt.UTC().Format(time.RFC3339)
			}
			return helpers.NewToolResultJSON(result)
		},
	}
}

// projectFileAddResult is what the tool hands back. ID is the durable handle: a
// reference is spent once, this can be attached as often as it is needed.
type projectFileAddResult struct {
	ID int64 `json:"id"`
	// Version is set when auto_new_version stored the upload as a new version
	// of an existing file, which ID then names.
	Version int64 `json:"version,omitempty"`
	// OtherFilesNamed lists the other files in the project with the same name,
	// when auto_new_version found more than one and versioned the newest.
	OtherFilesNamed []int64 `json:"other_files_with_this_name,omitempty"`
	Usage           string  `json:"usage"`
}

// ProjectFileAdd stores an uploaded file in a project's files area, which is
// what turns a single-use reference into a file that can be attached more than
// once.
func ProjectFileAdd(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodProjectFileAdd),
			Description: fmt.Sprintf("Store an uploaded file in a project's files area, where people "+
				"find it outside any one task or comment. Upload it first with %s, then pass the "+
				"reference here. Returns a numeric file ID which, unlike a reference, survives being "+
				"used: pass it in attachment_file_ids on %s, %s, %s, %s or %s to attach the same file "+
				"as many times as needed. Attaching a reference to a task, comment or message already files it "+
				"here, so use this tool to store a file on its own, to describe or categorise it, or "+
				"when it has to reach more than one place. To add a new version of a file that is "+
				"already here, use %s.",
				MethodUploadURLCreate, MethodTaskCreate, MethodTaskUpdate, MethodCommentCreate,
				MethodMessageCreate, MethodMessageReplyCreate, MethodFileVersionAdd),
			Annotations: &mcp.ToolAnnotations{
				Title:           "Add Project File",
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"project_id": {
						Type:        "integer",
						Description: "The ID of the project whose files area will hold the file.",
					},
					"reference": {
						Type:      "string",
						MinLength: new(1),
						Description: fmt.Sprintf("The reference of an uploaded file, as returned by %s or "+
							"%s. It is \"tf_\" followed by a UUID and the file extension, and can only be "+
							"used once.",
							MethodUploadURLCreate, MethodFileCreate),
					},
					"name": {
						Description: "Override the name the file was uploaded with, including its extension.",
						AnyOf:       []*jsonschema.Schema{{Type: "string"}, {Type: "null"}},
					},
					"description": {
						Description: "A description of the file.",
						AnyOf:       []*jsonschema.Schema{{Type: "string"}, {Type: "null"}},
					},
					"category_id": {
						Description: "File it under an existing file category. Wins over category_name.",
						AnyOf:       []*jsonschema.Schema{{Type: "integer"}, {Type: "null"}},
					},
					"category_name": {
						Description: "File it under a category with this name, creating one when the " +
							"project has none. Ignored when category_id is given.",
						AnyOf: []*jsonschema.Schema{{Type: "string"}, {Type: "null"}},
					},
					"tag_ids": helpers.TagIDsAssociateSchema("file"),
					"private": {
						Description: "Hide the file from client users.",
						AnyOf:       []*jsonschema.Schema{{Type: "boolean"}, {Type: "null"}},
					},
					"auto_new_version": {
						Description: fmt.Sprintf("Store it as a new version of the file in this project "+
							"with exactly the same name, rather than as a separate file; when no file has "+
							"that name, a new file is stored. Requires name, set to the file's name (the "+
							"name it was uploaded with). When several files share the name, the newest is "+
							"versioned and the others are listed. On that path category, privacy and tags "+
							"are the existing file's own and are left unchanged. When you already know the "+
							"file ID, use %s instead.", MethodFileVersionAdd),
						AnyOf: []*jsonschema.Schema{{Type: "boolean"}, {Type: "null"}},
					},
					"notify_current_user": {
						Description: "Notify the user adding the file. Defaults to false.",
						AnyOf:       []*jsonschema.Schema{{Type: "boolean"}, {Type: "null"}},
					},
				},
				Required: []string{"project_id", "reference"},
			},
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}

			var fileCreateRequest projects.FileCreateRequest
			var reference string
			// TagIDs is a LegacyNumericList, which the numeric list binder cannot
			// infer through, so it is bound as its underlying type and converted.
			var tagIDs []int64
			if err := helpers.ParamGroup(arguments,
				helpers.RequiredNumericParam(&fileCreateRequest.Path.ProjectID, "project_id"),
				helpers.RequiredParam(&reference, "reference"),
				helpers.OptionalPointerParam(&fileCreateRequest.Name, "name"),
				helpers.OptionalPointerParam(&fileCreateRequest.Description, "description"),
				helpers.OptionalNumericPointerParam(&fileCreateRequest.CategoryID, "category_id"),
				helpers.OptionalPointerParam(&fileCreateRequest.CategoryName, "category_name"),
				helpers.OptionalNumericListParam(&tagIDs, "tag_ids"),
				helpers.OptionalPointerParam(&fileCreateRequest.Private, "private"),
				helpers.OptionalPointerParam(&fileCreateRequest.AutoNewVersion, "auto_new_version"),
				helpers.OptionalPointerParam(&fileCreateRequest.NotifyCurrentUser, "notify_current_user"),
			); err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}
			fileCreateRequest.TagIDs = projects.LegacyNumericList(tagIDs)

			// A reference surrounded by whitespace is the model's, not the API's,
			// and the endpoint would reject it as unknown rather than as untidy.
			fileCreateRequest.PendingFileRef = projects.PendingFileRef(strings.TrimSpace(reference))
			if fileCreateRequest.PendingFileRef == "" {
				return helpers.NewToolResultTextError("reference must not be empty"), nil
			}

			if fileCreateRequest.AutoNewVersion != nil && *fileCreateRequest.AutoNewVersion {
				// The endpoint stores a separate file whatever autoNewVersion says,
				// so the match is made here and the version added through the
				// route that does version a file.
				if result, done, err := addProjectFileAsVersion(ctx, engine, fileCreateRequest); done {
					return result, err
				}
			}

			file, err := projects.FileCreate(ctx, engine, fileCreateRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to add the file to the project")
			}

			return helpers.NewToolResultJSON(projectFileAddResult{
				ID: int64(file.ID),
				Usage: fmt.Sprintf("Pass %d in attachment_file_ids on %s, %s, %s, %s or %s. Unlike a "+
					"reference, it can be used more than once.", file.ID, MethodTaskCreate, MethodTaskUpdate,
					MethodCommentCreate, MethodMessageCreate, MethodMessageReplyCreate),
			})
		},
	}
}

// parseAttachmentRefs reads the attachment references shared by the tools that
// can attach a file. It returns nil when the caller named none, so that the

// addProjectFileAsVersion carries out auto_new_version on add_project_file: it
// finds the file in the project with exactly the requested name and adds the
// upload as a new version of it. done is false when no file has that name,
// and the caller then stores a new file as usual; otherwise result and err are
// the tool's answer.
//
// The name has to come from the caller, because a pending file reference does
// not carry the name it was uploaded with and no route reports it. Asking for
// it before anything is sent leaves the reference unspent, so a caller that
// left it out can retry at no cost.
func addProjectFileAsVersion(
	ctx context.Context, engine *twapi.Engine, req projects.FileCreateRequest,
) (result *mcp.CallToolResult, done bool, err error) {
	var name string
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		return helpers.NewToolResultTextError("auto_new_version needs name, set to the name of the file "+
			"to version (the name it was uploaded with); nothing was stored and the reference is still "+
			"unused. Pass name, or use %s with the file's ID.", MethodFileVersionAdd), true, nil
	}

	matches, err := projectFilesNamed(ctx, engine, req.Path.ProjectID, name)
	if err != nil {
		result, err := helpers.HandleAPIError(err, "failed to look for a file with this name")
		return result, true, err
	}
	if len(matches) == 0 {
		return nil, false, nil
	}

	target, others := matches[0], make([]int64, 0, len(matches)-1)
	for _, file := range matches[1:] {
		others = append(others, file.ID)
	}

	version, err := twapi.Execute[fileVersionCreateRequest, *fileVersionCreateResponse](ctx, engine,
		fileVersionCreateRequest{FileID: target.ID, PendingFileRef: req.PendingFileRef, Description: req.Description})
	if err != nil {
		result, err := helpers.HandleAPIError(err, "failed to add the file as a new version")
		return result, true, err
	}

	result, err = helpers.NewToolResultJSON(projectFileAddResult{
		ID:              target.ID,
		Version:         int64(version.VersionNo),
		OtherFilesNamed: others,
		Usage: fmt.Sprintf("Stored as version %d of file %d. Add later versions with %s, passing this "+
			"file ID.", version.VersionNo, target.ID, MethodFileVersionAdd),
	})
	return result, true, err
}

// projectFileSearchMaxPages bounds the name lookup. The search term already
// narrows the list to names containing it, so even a project with many files
// rarely needs more than one page.
const projectFileSearchMaxPages = 10

// projectFilesNamed lists the files in a project whose name is exactly name,
// newest upload first. The search term matches names containing it, so the
// exact comparison is made here.
func projectFilesNamed(ctx context.Context, engine *twapi.Engine, projectID int64, name string) ([]projects.File, error) {
	var matches []projects.File
	for page := int64(1); page <= projectFileSearchMaxPages; page++ {
		req := projects.NewFileListRequest()
		req.Path.ProjectID = projectID
		req.Filters.SearchTerm = name
		req.Filters.Page = page
		req.Filters.PageSize = 100
		resp, err := projects.FileList(ctx, engine, req)
		if err != nil {
			return nil, err
		}
		for _, file := range resp.Files {
			if file.OriginalName == name || file.DisplayName == name {
				matches = append(matches, file)
			}
		}
		if !resp.Meta.Page.HasMore {
			break
		}
	}
	slices.SortStableFunc(matches, func(a, b projects.File) int {
		if c := b.UploadedAt.Compare(a.UploadedAt); c != 0 {
			return c
		}
		return cmp.Compare(b.ID, a.ID)
	})
	return matches, nil
}

// fileVersionCreateRequest adds an uploaded file as a new version of an
// existing one, through POST /files/{id}.json with
// {"fileversion":{"pendingFileRef":…,"description":…}}. The SDK models no
// request for this route, so it is defined here.
type fileVersionCreateRequest struct {
	FileID         int64
	PendingFileRef projects.PendingFileRef
	Description    *string
}

// HTTPRequest creates the HTTP request for fileVersionCreateRequest.
func (f fileVersionCreateRequest) HTTPRequest(ctx context.Context, server string) (*http.Request, error) {
	switch {
	case f.FileID <= 0:
		return nil, fmt.Errorf("file version requires a file")
	case f.PendingFileRef == "":
		return nil, fmt.Errorf("file version requires a pending file reference")
	}

	payload := struct {
		FileVersion struct {
			PendingFileRef projects.PendingFileRef `json:"pendingFileRef"`
			Description    *string                 `json:"description,omitempty"`
		} `json:"fileversion"`
	}{}
	payload.FileVersion.PendingFileRef = f.PendingFileRef
	payload.FileVersion.Description = f.Description

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to encode file version request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/files/%d.json", server, f.FileID), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

// fileVersionCreateResponse is the route's 201 answer, which carries the
// numbers as strings and the version number as a number.
type fileVersionCreateResponse struct {
	FileID        projects.LegacyNumber `json:"fileId"`
	FileVersionID projects.LegacyNumber `json:"fileVersionId"`
	VersionNo     projects.LegacyNumber `json:"versionNo"`
}

// HandleHTTPResponse decodes the response to fileVersionCreateRequest.
func (f *fileVersionCreateResponse) HandleHTTPResponse(resp *http.Response) error {
	if resp.StatusCode != http.StatusCreated {
		return twapi.NewHTTPError(resp, "failed to add file version")
	}
	if err := json.NewDecoder(resp.Body).Decode(f); err != nil {
		return fmt.Errorf("failed to decode file version response: %w", err)
	}
	return nil
}

// fileVersionAddResult is what twprojects-add_file_version hands back.
type fileVersionAddResult struct {
	ID            int64  `json:"id"`
	Version       int64  `json:"version"`
	FileVersionID int64  `json:"file_version_id"`
	Usage         string `json:"usage"`
}

// FileVersionAdd stores an uploaded file as a new version of an existing file,
// so its history stays on one file ID.
func FileVersionAdd(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodFileVersionAdd),
			Description: fmt.Sprintf("Add an uploaded file as a new version of an existing file, so it "+
				"keeps one file ID and its version history instead of becoming a second file. Upload the "+
				"new content first with %s, then pass the reference and the existing file's ID. Upload it "+
				"under the file's current name: the file takes the name of its latest version. Earlier "+
				"versions are kept. Use %s for a file that is not in the project yet.",
				MethodUploadURLCreate, MethodProjectFileAdd),
			Annotations: &mcp.ToolAnnotations{
				Title: "Add File Version",
				// A version is added on top of the ones already there, all of
				// which are kept, so nothing existing is overwritten.
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"file_id": {
						Type: "integer",
						Description: fmt.Sprintf("The ID of the existing file, as %s or %s returned.",
							MethodProjectFileAdd, MethodFileList),
					},
					"reference": {
						Type:      "string",
						MinLength: new(1),
						Description: fmt.Sprintf("The reference of the uploaded content, as returned by %s "+
							"or %s. It can only be used once.", MethodUploadURLCreate, MethodFileCreate),
					},
					"description": {
						Description: "A description of this version, such as what changed.",
						AnyOf:       []*jsonschema.Schema{{Type: "string"}, {Type: "null"}},
					},
				},
				Required: []string{"file_id", "reference"},
			},
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}

			var versionRequest fileVersionCreateRequest
			var reference string
			if err := helpers.ParamGroup(arguments,
				helpers.RequiredNumericParam(&versionRequest.FileID, "file_id"),
				helpers.RequiredParam(&reference, "reference"),
				helpers.OptionalPointerParam(&versionRequest.Description, "description"),
			); err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}
			versionRequest.PendingFileRef = projects.PendingFileRef(strings.TrimSpace(reference))
			if versionRequest.PendingFileRef == "" {
				return helpers.NewToolResultTextError("reference must not be empty"), nil
			}

			version, err := twapi.Execute[fileVersionCreateRequest, *fileVersionCreateResponse](ctx, engine,
				versionRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to add the file version")
			}

			return helpers.NewToolResultJSON(fileVersionAddResult{
				ID:            versionRequest.FileID,
				Version:       int64(version.VersionNo),
				FileVersionID: int64(version.FileVersionID),
				Usage: fmt.Sprintf("Stored as version %d of file %d; the file ID is unchanged.",
					version.VersionNo, versionRequest.FileID),
			})
		},
	}
}

// request omits the field entirely rather than sending an empty set.
func parseAttachmentRefs(arguments map[string]any) ([]projects.PendingFileRef, *mcp.CallToolResult) {
	var refs []projects.PendingFileRef
	if err := helpers.ParamGroup(arguments,
		helpers.OptionalListParam(&refs, "attachment_refs"),
	); err != nil {
		return nil, helpers.NewToolResultTextError("invalid attachment_refs: %s", err.Error())
	}

	cleaned := make([]projects.PendingFileRef, 0, len(refs))
	for _, ref := range refs {
		if trimmed := projects.PendingFileRef(strings.TrimSpace(string(ref))); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, nil
	}
	return cleaned, nil
}

// attachmentFileIDsSchema returns the schema for the file identifier parameter,
// which is what a caller uses to attach a file that already exists.
//
// It is a separate parameter rather than a value attachment_refs also accepts,
// because the two are not interchangeable: a reference is spent by the first
// attachment and an identifier is not. Telling them apart by the "tf_" prefix
// would work today and encode a guess about the API's identifier format that
// even the SDK declines to make.
func attachmentFileIDsSchema(entity string) *jsonschema.Schema {
	return &jsonschema.Schema{
		Description: fmt.Sprintf(
			"IDs of files already in a project's files area to attach to the %s, as returned by "+
				"%s or read from an item's attachments. Unlike a reference these can be used "+
				"repeatedly, so this is how one file reaches several places. Files are added to "+
				"whatever is already attached; nothing is removed.",
			entity, MethodProjectFileAdd),
		AnyOf: []*jsonschema.Schema{
			{Type: "array", Items: &jsonschema.Schema{Type: "integer"}},
			{Type: "null"},
		},
	}
}

// legacyAttachmentFileIDsSchema is attachmentFileIDsSchema for the comment and
// message routes, which only attach a file from the item's own project.
func legacyAttachmentFileIDsSchema(entity string) *jsonschema.Schema {
	schema := attachmentFileIDsSchema(entity)
	schema.Description += fmt.Sprintf(" Each file must be in the same project as the %s.", entity)
	return schema
}

// parseAttachmentFileIDs reads the identifiers of files that already exist.
func parseAttachmentFileIDs(arguments map[string]any) ([]int64, *mcp.CallToolResult) {
	var fileIDs []int64
	if err := helpers.ParamGroup(arguments,
		helpers.OptionalNumericListParam(&fileIDs, "attachment_file_ids"),
	); err != nil {
		return nil, helpers.NewToolResultTextError("invalid attachment_file_ids: %s", err.Error())
	}
	return fileIDs, nil
}

// parseTaskAttachments reads the attachments for the task tools, which take the
// structured form rather than a plain list.
func parseTaskAttachments(arguments map[string]any) (*projects.TaskAttachments, *mcp.CallToolResult) {
	refs, toolResult := parseAttachmentRefs(arguments)
	if toolResult != nil {
		return nil, toolResult
	}

	fileIDs, toolResult := parseAttachmentFileIDs(arguments)
	if toolResult != nil {
		return nil, toolResult
	}

	if len(refs) == 0 && len(fileIDs) == 0 {
		return nil, nil
	}

	var attachments projects.TaskAttachments
	if len(refs) > 0 {
		attachments.PendingFiles = make([]projects.TaskAttachmentPendingFile, 0, len(refs))
		for _, ref := range refs {
			attachments.PendingFiles = append(attachments.PendingFiles,
				projects.TaskAttachmentPendingFile{Reference: ref})
		}
	}
	if len(fileIDs) > 0 {
		attachments.Files = make([]projects.TaskAttachmentFile, 0, len(fileIDs))
		for _, fileID := range fileIDs {
			attachments.Files = append(attachments.Files, projects.TaskAttachmentFile{ID: fileID})
		}
	}
	return &attachments, nil
}

// sanitizeFileName reduces a caller-supplied name to something safe to store as
// an attachment name.
//
// Models emit paths rather than names, and both "docs/plan.md" and a Windows
// style path turn up. path.Base only understands the forward slash, so the
// backslash form has to be removed explicitly.
func sanitizeFileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if index := strings.LastIndexAny(name, `/\`); index >= 0 {
		name = name[index+1:]
	}
	// Control characters would break any downstream header carrying the name.
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)

	switch name {
	case "", ".", "..":
		return "", fmt.Errorf("name must be a file name, not a path")
	}

	if len(name) > maxFileNameBytes {
		// Keep the extension so the file still opens with the right application,
		// and cut the stem on a rune boundary so the name stays valid UTF-8.
		extension := path.Ext(name)
		if len(extension) > maxFileNameBytes/2 {
			extension = "" // a late dot, not an extension
		}
		stem := name[:len(name)-len(extension)]
		stem = strings.ToValidUTF8(stem[:maxFileNameBytes-len(extension)], "")
		name = stem + extension
	}
	return name, nil
}

// maxDownloadBytes caps the content twprojects-download_file returns inline.
//
// The content travels back inside the JSON-RPC response, base64-encoded when it
// is not text, and everything the client keeps of it lands in the model's
// context. Ten megabytes is already well past what any client passes on
// intact; the cap exists so a request for a large archive fails with a result
// the caller can act on instead of a response nothing downstream can hold.
const maxDownloadBytes = 10 << 20

var (
	fileGetOutputSchema      *jsonschema.Schema
	fileListOutputSchema     *jsonschema.Schema
	fileDownloadOutputSchema *jsonschema.Schema
)

// fileOrdering is the order-by vocabulary of the files list endpoint.
var fileOrdering = newOrdering("files",
	projects.FileOrderByName,
	projects.FileOrderByProjectName,
	projects.FileOrderByCategoryName,
	projects.FileOrderByDateUploaded,
	projects.FileOrderBySize,
	projects.FileOrderByID,
)

// fileDownloadResult describes the content twprojects-download_file returns
// beside it. It exists to generate the published output schema.
type fileDownloadResult struct {
	// Name is the file name the server suggests for the content.
	Name string `json:"name"`

	// MIMEType is the media type of the content.
	MIMEType string `json:"mimeType"`

	// Size is the number of bytes in the content.
	Size int64 `json:"size"`
}

func init() {
	var err error

	// generate the output schemas only once
	fileGetOutputSchema, err = jsonschema.For[projects.FileGetResponse](
		helpers.WithDateTypeSchema(&jsonschema.ForOptions{}),
	)
	if err != nil {
		panic(fmt.Sprintf("failed to generate JSON schema for FileGetResponse: %v", err))
	}
	helpers.WithMetaWebLinkSchema(fileGetOutputSchema)
	fileListOutputSchema, err = jsonschema.For[projects.FileListResponse](
		helpers.WithDateTypeSchema(&jsonschema.ForOptions{}),
	)
	if err != nil {
		panic(fmt.Sprintf("failed to generate JSON schema for FileListResponse: %v", err))
	}
	helpers.WithMetaWebLinkSchema(fileListOutputSchema)
	fileDownloadOutputSchema, err = jsonschema.For[fileDownloadResult](&jsonschema.ForOptions{})
	if err != nil {
		panic(fmt.Sprintf("failed to generate JSON schema for fileDownloadResult: %v", err))
	}
}

// FileGet retrieves a file's details in Teamwork.com.
func FileGet(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodFileGet),
			Description: fmt.Sprintf("Get a file's details: name, size, uploader, version history, the tasks, "+
				"messages and comments it is attached to, and its downloadURL. The downloadURL needs the "+
				"caller's own Teamwork session, so hand it to a signed-in user rather than fetching it; use %s "+
				"to read the content here.", MethodFileDownload),
			Annotations: &mcp.ToolAnnotations{
				Title:           "Get File",
				ReadOnlyHint:    true,
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"id": {
						Type:        "integer",
						Description: "The ID of the file to get.",
					},
					"version": {
						Description: "The version number whose details, size and downloadURL are returned. Omit for " +
							"the latest version.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer", Minimum: new(1.0)},
							{Type: "null"},
						},
					},
					"include_versions": {
						Description: "Whether to include the file's whole version history under versions. " +
							"Defaults to false.",
						AnyOf: []*jsonschema.Schema{
							{Type: "boolean"},
							{Type: "null"},
						},
					},
					"fields": helpers.FieldsSchema[projects.File]("file"),
				},
				Required: []string{"id"},
			},
			OutputSchema: helpers.WithOptionalFields(fileGetOutputSchema),
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var fileGetRequest projects.FileGetRequest

			// The uploader is the one relation a reader of a file always wants
			// resolved to a name.
			fileGetRequest.Include = []projects.FileRequestSideload{
				projects.FileRequestSideloadUsers,
			}

			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}
			err := helpers.ParamGroup(arguments,
				helpers.RequiredNumericParam(&fileGetRequest.Path.ID, "id"),
				helpers.OptionalNumericParam(&fileGetRequest.Version, "version"),
				helpers.OptionalParam(&fileGetRequest.IncludeVersions, "include_versions"),
				helpers.OptionalFieldsParam[projects.File](&fileGetRequest.Fields.File, "fields"),
			)
			if err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			if len(fileGetRequest.Fields.File) > 0 {
				// A selection names what the caller wants; the sideload would return
				// the bulk it exists to avoid.
				fileGetRequest.Include = nil
				return helpers.NewRawToolResult(ctx, engine, fileGetRequest, "failed to get file",
					helpers.WebLinkerWithIDPathBuilder("/app/files"),
				)
			}

			file, err := projects.FileGet(ctx, engine, fileGetRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to get file")
			}

			encoded, err := json.Marshal(file)
			if err != nil {
				return nil, err
			}
			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{
						Text: string(helpers.WebLinker(ctx, encoded,
							helpers.WebLinkerWithIDPathBuilder("/app/files"),
						)),
					},
				},
				StructuredContent: helpers.StructuredWebLinker(ctx, file,
					helpers.WebLinkerWithIDPathBuilder("/app/files"),
				),
			}, nil
		},
	}
}

// FileList lists files in Teamwork.com.
func FileList(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodFileList),
			Description: fmt.Sprintf("List the files in a project's files area, or across every project when no "+
				"project_id is given. Files attached to tasks, comments and messages live there too, so task_id "+
				"answers \"what is attached to this task\". Deleted files are left out unless show_deleted is "+
				"true. Each row carries a downloadURL that needs the caller's own Teamwork session; use %s to "+
				"read the content here.", MethodFileDownload),
			Annotations: &mcp.ToolAnnotations{
				Title:           "List Files",
				ReadOnlyHint:    true,
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"project_id": {
						Description: "The ID of the project whose files area to list. Omit to list files across " +
							"every project the caller can access.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer"},
							{Type: "null"},
						},
					},
					"task_id": {
						Description: "Only files attached to this task.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer"},
							{Type: "null"},
						},
					},
					"ids": {
						Description: "Only files with these IDs.",
						AnyOf: []*jsonschema.Schema{
							{Type: "array", Items: &jsonschema.Schema{Type: "integer"}},
							{Type: "null"},
						},
					},
					"category_id": {
						Description: "Only files in this file category.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer"},
							{Type: "null"},
						},
					},
					"tag_ids": {
						Description: "Only files carrying any of these tags.",
						AnyOf: []*jsonschema.Schema{
							{Type: "array", Items: &jsonschema.Schema{Type: "integer"}},
							{Type: "null"},
						},
					},
					"user_ids": {
						Description: "Only files uploaded by these users.",
						AnyOf: []*jsonschema.Schema{
							{Type: "array", Items: &jsonschema.Schema{Type: "integer"}},
							{Type: "null"},
						},
					},
					"search_term": {
						Description: "Only files whose name contains this term. Set search_all_fields to also match " +
							"the extension, the category, the original name and the uploader's name.",
						AnyOf: []*jsonschema.Schema{
							{Type: "string"},
							{Type: "null"},
						},
					},
					"search_all_fields": {
						Description: "Whether search_term also matches the file extension, the file category, the " +
							"original file name and the name of the latest uploader. Defaults to false.",
						AnyOf: []*jsonschema.Schema{
							{Type: "boolean"},
							{Type: "null"},
						},
					},
					"uploaded_after": helpers.DateFilterSchema("Only files whose selected version was uploaded on " +
						"or after this day (YYYY-MM-DD). The day itself is included."),
					"uploaded_before": helpers.DateFilterSchema("Only files whose selected version was uploaded " +
						"before this day (YYYY-MM-DD). The bound is the first instant of the day, so files " +
						"uploaded during it are excluded; name the following day to include it."),
					"updated_after": updatedAfterSchema("Only files changed strictly after this instant, " +
						"on the file or on its selected version."),
					"show_deleted": {
						Description: "Whether to also list deleted files. Defaults to false.",
						AnyOf: []*jsonschema.Schema{
							{Type: "boolean"},
							{Type: "null"},
						},
					},
					"skip_external_files": {
						Description: "Whether to leave out files that live in a linked cloud storage provider " +
							"(Google Drive, Dropbox, Box, OneDrive, SharePoint) and list uploads only. Defaults to " +
							"false. A row's fileSource tells the two apart.",
						AnyOf: []*jsonschema.Schema{
							{Type: "boolean"},
							{Type: "null"},
						},
					},
					"order_by":   fileOrdering.orderBySchema(),
					"order_mode": orderModeSchema(),
					"page":       helpers.PageSchema(),
					"page_size":  helpers.PageSizeSchema(),
					"verbose":    helpers.VerboseSchema(),
					"count_only": helpers.CountOnlySchema("files"),
					"fields":     helpers.FieldsSchema[projects.File]("file"),
				},
				Required: []string{},
			},
			OutputSchema: helpers.WithCountOnlySchema(helpers.WithOptionalFields(fileListOutputSchema)),
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var fileListRequest projects.FileListRequest

			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}
			verbose := true
			var countOnly bool
			err := helpers.ParamGroup(arguments,
				helpers.OptionalNumericParam(&fileListRequest.Path.ProjectID, "project_id"),
				helpers.OptionalNumericParam(&fileListRequest.Filters.TaskID, "task_id"),
				helpers.OptionalNumericListParam(&fileListRequest.Filters.IDs, "ids"),
				helpers.OptionalNumericParam(&fileListRequest.Filters.CategoryID, "category_id"),
				helpers.OptionalNumericListParam(&fileListRequest.Filters.TagIDs, "tag_ids"),
				helpers.OptionalNumericListParam(&fileListRequest.Filters.UserIDs, "user_ids"),
				helpers.OptionalParam(&fileListRequest.Filters.SearchTerm, "search_term"),
				helpers.OptionalParam(&fileListRequest.Filters.SearchAllFields, "search_all_fields"),
				helpers.OptionalDatePointerParam(&fileListRequest.Filters.UploadedStartDate, "uploaded_after"),
				helpers.OptionalDatePointerParam(&fileListRequest.Filters.UploadedEndDate, "uploaded_before"),
				helpers.OptionalTimePointerParam(&fileListRequest.Filters.UpdatedAfter, "updated_after",
					helpers.NotBefore(updatedAfterEpoch)),
				helpers.OptionalParam(&fileListRequest.Filters.ShowDeleted, "show_deleted"),
				helpers.OptionalParam(&fileListRequest.Filters.SkipExternalFiles, "skip_external_files"),
				fileOrdering.param(&fileListRequest.Filters.OrderBy, &fileListRequest.Filters.OrderMode),
				helpers.OptionalNumericParam(&fileListRequest.Filters.Page, "page"),
				helpers.OptionalNumericParam(&fileListRequest.Filters.PageSize, "page_size"),
				helpers.OptionalParam(&verbose, "verbose"),
				helpers.OptionalParam(&countOnly, "count_only"),
				helpers.OptionalFieldsParam[projects.File](&fileListRequest.Filters.Fields.Files, "fields"),
			)
			if err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			if countOnly {
				return helpers.NewCountToolResult(ctx, engine, fileListRequest, "failed to count files")
			}

			switch {
			case len(fileListRequest.Filters.Fields.Files) > 0:
				// An explicit selection is answered as is, with no sideloads.
			case verbose:
				fileListRequest.Filters.Include = []projects.FileRequestSideload{
					projects.FileRequestSideloadUsers,
					projects.FileRequestSideloadProjects,
				}
			default:
				fileListRequest.Filters.Fields.Files = []projects.FileField{
					projects.FileFieldID,
					projects.FileFieldDisplayName,
					projects.FileFieldSize,
				}
			}

			resp, err := twapi.ExecuteRaw(ctx, engine, fileListRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to list files")
			}
			defer func() {
				_ = resp.Body.Close()
			}()
			if resp.StatusCode != http.StatusOK {
				return helpers.HandleAPIError(twapi.NewHTTPError(resp, "failed to list files"), "failed to list files")
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to read response body: %w", err)
			}

			linked := helpers.WebLinker(ctx, body, helpers.WebLinkerWithIDPathBuilder("/app/files"))
			result := &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{Text: string(linked)},
				},
			}
			var structured any
			if err := json.Unmarshal(linked, &structured); err != nil {
				return nil, fmt.Errorf("failed to decode response: %w", err)
			}
			result.StructuredContent = structured
			return result, nil
		},
	}
}

// FileDownload returns the content of a file in Teamwork.com.
func FileDownload(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodFileDownload),
			Description: fmt.Sprintf("Read the content of a file stored in Teamwork.com: text files come back as "+
				"text, images as an image, and anything else as a base64 resource with its media type. Files "+
				"over %d MB are refused; point the user at the file's downloadURL from %s instead. The file ID "+
				"is in a task's or message reply's attachments and a comment's files (each {id, type: "+
				"\"files\"}), or comes from %s. To save a file to disk rather than read it here, use %s, "+
				"which hands back a link to fetch the bytes from directly.",
				maxDownloadBytes>>20, MethodFileGet, MethodFileList, MethodDownloadURLGet),
			Annotations: &mcp.ToolAnnotations{
				Title:           "Download File",
				ReadOnlyHint:    true,
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"id": {
						Type:        "integer",
						Description: "The ID of the file to download.",
					},
					"version": {
						Description: "The version number to download. Omit for the latest version.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer", Minimum: new(1.0)},
							{Type: "null"},
						},
					},
				},
				Required: []string{"id"},
			},
			OutputSchema: fileDownloadOutputSchema,
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var fileDownloadRequest projects.FileDownloadRequest

			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}
			err := helpers.ParamGroup(arguments,
				helpers.RequiredNumericParam(&fileDownloadRequest.Path.ID, "id"),
				helpers.OptionalNumericParam(&fileDownloadRequest.Version, "version"),
			)
			if err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			download, err := projects.FileDownload(ctx, engine, fileDownloadRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to download file")
			}
			defer func() {
				_ = download.Body.Close()
			}()

			if download.Size > maxDownloadBytes {
				return helpers.NewToolResultTextError("file is %d bytes, over the %d MB limit; share its downloadURL "+
					"from %s with the user instead", download.Size, maxDownloadBytes>>20, MethodFileGet), nil
			}
			// One byte past the cap is enough to know the body does not fit, without
			// holding all of it for a server that did not announce the length.
			content, err := io.ReadAll(io.LimitReader(download.Body, maxDownloadBytes+1))
			if err != nil {
				return nil, fmt.Errorf("failed to read file content: %w", err)
			}
			if len(content) > maxDownloadBytes {
				return helpers.NewToolResultTextError("file is over the %d MB limit; share its downloadURL from %s "+
					"with the user instead", maxDownloadBytes>>20, MethodFileGet), nil
			}

			mimeType := downloadMIMEType(download.ContentType, download.Name)
			result := fileDownloadResult{
				Name:     download.Name,
				MIMEType: mimeType,
				Size:     int64(len(content)),
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return nil, err
			}

			var payload mcp.Content
			switch {
			case strings.HasPrefix(mimeType, "image/"):
				payload = &mcp.ImageContent{Data: content, MIMEType: mimeType}
			case isTextualMIMEType(mimeType) && utf8.Valid(content):
				payload = &mcp.TextContent{Text: string(content)}
			default:
				payload = &mcp.EmbeddedResource{
					Resource: &mcp.ResourceContents{
						URI:      fmt.Sprintf("twprojects://files/%d", fileDownloadRequest.Path.ID),
						MIMEType: mimeType,
						Blob:     content,
					},
				}
			}

			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{Text: string(encoded)},
					payload,
				},
				StructuredContent: result,
			}, nil
		},
	}
}

// downloadURLGetResult is what twprojects-get_download_url hands back:
// everything the caller needs to fetch the file itself, with nothing further
// required of this server.
type downloadURLGetResult struct {
	ID          int64  `json:"id"`
	Version     int64  `json:"version,omitempty"`
	Name        string `json:"name,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Method      string `json:"method"`
	DownloadURL string `json:"download_url"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Usage       string `json:"usage"`
}

// DownloadURLGet hands back a short-lived storage URL for a file, so its
// contents can be fetched without passing through this server or the model.
//
// It sends the request twprojects-download_file does, but stops at the
// redirect: the download route answers with a 302 to a signed storage URL, and
// that URL is the result. A signed URL opens one object for a few minutes and
// carries no Teamwork credential.
func DownloadURLGet(engine *twapi.Engine) toolsets.ToolWrapper {
	return toolsets.ToolWrapper{
		Tool: &mcp.Tool{
			Name: string(MethodDownloadURLGet),
			Description: fmt.Sprintf("Get a short-lived URL to fetch an existing file's bytes from, so the file "+
				"can be saved to disk without being read into the conversation. Use this whenever the file has "+
				"to arrive byte-for-byte identical — a script to run, a document to check by hash or edit and "+
				"upload again — because the bytes go straight from storage to you. Fetch it with a plain GET "+
				"and no authorization header before expires_at; the link opens this one file only. Use %s "+
				"instead to read the content here, and %s to send a file back.",
				MethodFileDownload, MethodUploadURLCreate),
			Annotations: &mcp.ToolAnnotations{
				Title:        "Get Download URL",
				ReadOnlyHint: true,
				// The URL addresses Teamwork.com's own storage for a file in the
				// caller's own account, as the download itself does.
				DestructiveHint: new(false),
				OpenWorldHint:   new(false),
			},
			InputSchema: &jsonschema.Schema{
				Type: "object",
				Properties: map[string]*jsonschema.Schema{
					"id": {
						Type:        "integer",
						Description: "The ID of the file to fetch.",
					},
					"version": {
						Description: "The version number to fetch. Omit for the latest version.",
						AnyOf: []*jsonschema.Schema{
							{Type: "integer", Minimum: new(1.0)},
							{Type: "null"},
						},
					},
				},
				Required: []string{"id"},
			},
		},
		Handler: func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var fileDownloadRequest projects.FileDownloadRequest

			var arguments map[string]any
			if err := json.Unmarshal(request.Params.Arguments, &arguments); err != nil {
				return helpers.NewToolResultTextError("failed to decode request: %s", err.Error()), nil
			}
			err := helpers.ParamGroup(arguments,
				helpers.RequiredNumericParam(&fileDownloadRequest.Path.ID, "id"),
				helpers.OptionalNumericParam(&fileDownloadRequest.Version, "version"),
			)
			if err != nil {
				return helpers.NewToolResultTextError("invalid parameters: %s", err.Error()), nil
			}

			// The same request download_file sends, so the route, query and
			// credentials cannot drift between the two, with the redirect left
			// unfollowed: following it would fetch the file through this server.
			resp, err := twapi.ExecuteRaw(twctx.WithoutRedirects(ctx), engine, fileDownloadRequest)
			if err != nil {
				return helpers.HandleAPIError(err, "failed to create download URL")
			}
			// The body is never read: on a redirect it is empty, and on anything
			// else it is not the file.
			defer func() {
				_ = resp.Body.Close()
			}()

			switch {
			case resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest:
			case resp.StatusCode == http.StatusOK:
				// The route answers a file or version that does not exist with
				// an empty 200 rather than a 404.
				return helpers.NewToolResultTextError("Teamwork.com returned no storage link for file %d: the file "+
					"or the requested version may not exist. Check it with %s, or use %s to read the content "+
					"here instead.", fileDownloadRequest.Path.ID, MethodFileGet, MethodFileDownload), nil
			default:
				return helpers.HandleAPIError(twapi.NewHTTPError(resp, "failed to create download URL"),
					"failed to create download URL")
			}

			location, err := resp.Location()
			// Anything other than a signed storage URL, such as a sign-in page,
			// is not something a caller can fetch without credentials. Its
			// address is left out of the error, which goes into the conversation.
			if err != nil || location.Scheme != "https" || !presigned.IsURL(location) {
				return helpers.NewToolResultTextError("Teamwork.com redirected file %d somewhere other than file "+
					"storage, so it cannot be offered as a link; use %s to read the content here instead.",
					fileDownloadRequest.Path.ID, MethodFileDownload), nil
			}

			result := downloadURLGetResult{
				ID:          fileDownloadRequest.Path.ID,
				Version:     fileDownloadRequest.Version,
				Name:        signedFileName(location),
				Method:      http.MethodGet,
				DownloadURL: location.String(),
				Usage: "Fetch download_url with a plain GET and no authorization header before expires_at, " +
					"for example curl -fsSL -o <file> '<download_url>'. Ask for a new link once it has expired.",
			}
			result.ContentType = signedContentType(location, result.Name)
			if expiresAt := presigned.ExpiresAt(location); !expiresAt.IsZero() {
				result.ExpiresAt = expiresAt.Format(time.RFC3339)
			}
			return helpers.NewToolResultJSON(result)
		},
	}
}

// signedFileName reads the file name storage will suggest, which the download
// route signs into the URL as the response's Content-Disposition. It is empty
// when the URL carries none.
func signedFileName(u *url.URL) string {
	_, params, err := mime.ParseMediaType(u.Query().Get("response-content-disposition"))
	if err != nil {
		return ""
	}
	return params["filename"]
}

// signedContentType is the media type storage will answer with when the URL
// overrides it, and otherwise the one the file name's extension implies. It is
// empty when neither says, rather than a guess.
func signedContentType(u *url.URL, name string) string {
	contentType := u.Query().Get("response-content-type")
	if contentType == "" && name != "" {
		contentType = mime.TypeByExtension(path.Ext(name))
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	return mediaType
}

// downloadMIMEType settles the media type of a download. The storage service
// answers with the type the file was uploaded under, which is a generic
// octet-stream for anything the uploader's client did not recognise, so the
// file name's extension is the fallback.
func downloadMIMEType(contentType, name string) string {
	mimeType, _, err := mime.ParseMediaType(contentType)
	if err == nil && mimeType != "" && mimeType != "application/octet-stream" {
		return mimeType
	}
	if byExtension := mime.TypeByExtension(path.Ext(name)); byExtension != "" {
		if parsed, _, err := mime.ParseMediaType(byExtension); err == nil {
			return parsed
		}
	}
	return "application/octet-stream"
}

// isTextualMIMEType reports whether content of the given media type is worth
// returning as text rather than as a base64 blob.
func isTextualMIMEType(mimeType string) bool {
	switch {
	case strings.HasPrefix(mimeType, "text/"):
		return true
	case mimeType == "application/json", mimeType == "application/xml":
		return true
	case strings.HasSuffix(mimeType, "+json"), strings.HasSuffix(mimeType, "+xml"):
		return true
	}
	return false
}

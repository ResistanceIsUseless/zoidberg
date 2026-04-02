package llm

// BedrockClient implements LLMClient for Amazon Bedrock using the
// Anthropic Messages API format (Bedrock's "converse" API wraps it).
//
// Authentication uses the AWS SDK v2 credential chain:
//   - SSO profile (aws sso login --profile <profile>)
//   - Environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)
//   - Instance metadata (EC2/ECS/Lambda)
//
// Config example:
//
//	llm:
//	  providers:
//	    bedrock:
//	      region: "us-east-2"
//	      profile: "ClaudeCodeBedrockAccess-246412345424"
//	  tiers:
//	    smart:
//	      provider: bedrock
//	      model: "us.anthropic.claude-sonnet-4-20250514-v1:0"

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"

	"github.com/ResistanceIsUseless/zoidberg/internal/config"
)

// BedrockClient talks to Amazon Bedrock's Converse API.
type BedrockClient struct {
	client  *bedrockruntime.Client
	region  string
	profile string
}

// NewBedrockClient creates a Bedrock provider client using AWS SDK credential chain.
func NewBedrockClient(cfg config.ProviderConfig) (*BedrockClient, error) {
	region := cfg.Region
	if region == "" {
		region = "us-east-2"
	}

	var opts []func(*awsconfig.LoadOptions) error
	opts = append(opts, awsconfig.WithRegion(region))

	if cfg.Profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(cfg.Profile))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("bedrock: load AWS config: %w", err)
	}

	client := bedrockruntime.NewFromConfig(awsCfg)

	log.Printf("[bedrock] initialized (region=%s, profile=%q)", region, cfg.Profile)

	return &BedrockClient{
		client:  client,
		region:  region,
		profile: cfg.Profile,
	}, nil
}

func (c *BedrockClient) Name() string          { return "bedrock" }
func (c *BedrockClient) SupportsToolUse() bool { return true }

// Complete sends a completion request via the Bedrock Converse API.
// Retries up to maxRetries on transient errors with exponential backoff.
func (c *BedrockClient) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, error) {
	// Separate system prompt from messages.
	var systemParts []types.SystemContentBlock
	var messages []types.Message

	for _, m := range req.Messages {
		switch m.Role {
		case "system":
			systemParts = append(systemParts, &types.SystemContentBlockMemberText{
				Value: m.Content,
			})

		case "user":
			messages = append(messages, types.Message{
				Role: types.ConversationRoleUser,
				Content: []types.ContentBlock{
					&types.ContentBlockMemberText{Value: m.Content},
				},
			})

		case "assistant":
			if len(m.ToolCalls) > 0 {
				var blocks []types.ContentBlock
				if m.Content != "" {
					blocks = append(blocks, &types.ContentBlockMemberText{Value: m.Content})
				}
				for _, tc := range m.ToolCalls {
					var input map[string]interface{}
					if err := json.Unmarshal([]byte(tc.Function.Arguments), &input); err != nil {
						input = map[string]interface{}{"raw": tc.Function.Arguments}
					}
					blocks = append(blocks, &types.ContentBlockMemberToolUse{
						Value: types.ToolUseBlock{
							ToolUseId: &tc.ID,
							Name:      &tc.Function.Name,
							Input:     document.NewLazyDocument(input),
						},
					})
				}
				messages = append(messages, types.Message{
					Role:    types.ConversationRoleAssistant,
					Content: blocks,
				})
			} else {
				messages = append(messages, types.Message{
					Role: types.ConversationRoleAssistant,
					Content: []types.ContentBlock{
						&types.ContentBlockMemberText{Value: m.Content},
					},
				})
			}

		case "tool":
			// Tool results go as user messages with tool_result content.
			var resultContent map[string]interface{}
			if err := json.Unmarshal([]byte(m.Content), &resultContent); err != nil {
				resultContent = nil
			}
			toolResultID := m.ToolCallID
			messages = append(messages, types.Message{
				Role: types.ConversationRoleUser,
				Content: []types.ContentBlock{
					&types.ContentBlockMemberToolResult{
						Value: types.ToolResultBlock{
							ToolUseId: &toolResultID,
							Content: []types.ToolResultContentBlock{
								&types.ToolResultContentBlockMemberText{Value: m.Content},
							},
						},
					},
				},
			})
		}
	}

	// Convert tools to Bedrock's ToolConfiguration.
	var toolConfig *types.ToolConfiguration
	if len(req.Tools) > 0 {
		var tools []types.Tool
		for _, t := range req.Tools {
			schemaMap := convertSchemaToMap(t.Function.Parameters)
			name := t.Function.Name
			desc := t.Function.Description
			tools = append(tools, &types.ToolMemberToolSpec{
				Value: types.ToolSpecification{
					Name:        &name,
					Description: &desc,
					InputSchema: &types.ToolInputSchemaMemberJson{
						Value: document.NewLazyDocument(schemaMap),
					},
				},
			})
		}
		toolConfig = &types.ToolConfiguration{Tools: tools}
	}

	input := &bedrockruntime.ConverseInput{
		ModelId:  &req.Model,
		Messages: messages,
		InferenceConfig: &types.InferenceConfiguration{
			MaxTokens:   int32Ptr(int32(req.MaxTokens)),
			Temperature: float32Ptr(float32(req.Temperature)),
		},
	}
	if len(systemParts) > 0 {
		input.System = systemParts
	}
	if toolConfig != nil {
		input.ToolConfig = toolConfig
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<(attempt-1)) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}

		output, err := c.client.Converse(ctx, input)
		if err != nil {
			errMsg := err.Error()
			// Retry on throttling and server errors.
			if strings.Contains(errMsg, "ThrottlingException") ||
				strings.Contains(errMsg, "ServiceUnavailable") ||
				strings.Contains(errMsg, "InternalServerException") {
				lastErr = fmt.Errorf("bedrock API error: %w", err)
				continue
			}
			return nil, fmt.Errorf("bedrock API error: %w", err)
		}

		// Parse response.
		var contentText string
		var toolCalls []ToolCall

		if output.Output != nil {
			if msgOutput, ok := output.Output.(*types.ConverseOutputMemberMessage); ok {
				for _, block := range msgOutput.Value.Content {
					switch v := block.(type) {
					case *types.ContentBlockMemberText:
						contentText += v.Value
					case *types.ContentBlockMemberToolUse:
						// Unmarshal the document.Interface input back to JSON string.
						var inputMap interface{}
						if v.Value.Input != nil {
							_ = v.Value.Input.UnmarshalSmithyDocument(&inputMap)
						}
						argsBytes, _ := json.Marshal(inputMap)
						args := string(argsBytes)
						toolCalls = append(toolCalls, ToolCall{
							ID:   derefStr(v.Value.ToolUseId),
							Type: "function",
							Function: struct {
								Name      string `json:"name"`
								Arguments string `json:"arguments"`
							}{
								Name:      derefStr(v.Value.Name),
								Arguments: args,
							},
						})
					}
				}
			}
		}

		// Extract usage.
		var promptTokens, completionTokens int
		if output.Usage != nil {
			promptTokens = int(derefInt32(output.Usage.InputTokens))
			completionTokens = int(derefInt32(output.Usage.OutputTokens))
		}

		// Map stop reason.
		finishReason := "stop"
		if output.StopReason == types.StopReasonToolUse {
			finishReason = "tool_calls"
		} else if output.StopReason == types.StopReasonMaxTokens {
			finishReason = "length"
		}

		cost := estimateCost(req.Model, promptTokens, completionTokens)

		return &CompletionResponse{
			Content:      contentText,
			ToolCalls:    toolCalls,
			Model:        req.Model,
			FinishReason: finishReason,
			Usage: Usage{
				PromptTokens:     promptTokens,
				CompletionTokens: completionTokens,
				TotalTokens:      promptTokens + completionTokens,
				EstimatedCost:    cost,
			},
		}, nil
	}

	return nil, fmt.Errorf("bedrock request failed after %d retries: %w", maxRetries, lastErr)
}

// convertSchemaToMap converts a Schema to a map[string]interface{} for Bedrock tool specs.
func convertSchemaToMap(s Schema) map[string]interface{} {
	data, err := json.Marshal(s)
	if err != nil {
		return map[string]interface{}{"type": "object"}
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return map[string]interface{}{"type": "object"}
	}
	return m
}

// Helper pointer functions.
func int32Ptr(v int32) *int32       { return &v }
func float32Ptr(v float32) *float32 { return &v }

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefInt32(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}

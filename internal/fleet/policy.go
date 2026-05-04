package fleet

// Policy defines routing rules for tool dispatch.
type Policy struct {
	ToolOverrides  map[string]string // tool name → pool name
	CategoryRoutes map[string]string // category → pool name
	Default        string            // default pool name
}

// Tool categories — matches fieldkit-mcp's conventions.
const (
	CategoryPassive = "passive"
	CategoryActive  = "active"
	CategoryBrowser = "browser"
)

// toolCategories maps known tools to their category.
var toolCategories = map[string]string{
	// Passive / OSINT
	"subfinder":    CategoryPassive,
	"dnsx":         CategoryPassive,
	"theHarvester": CategoryPassive,
	"trufflehog":   CategoryPassive,

	// Active scanning
	"nuclei": CategoryActive,
	"httpx":  CategoryActive,
	"nmap":   CategoryActive,
	"katana": CategoryActive,
	"ffuf":   CategoryActive,

	// Browser
	"chromium":      CategoryBrowser,
	"google-chrome": CategoryBrowser,
}

// Route determines which pool a tool should be dispatched to.
func (p *Policy) Route(tool string) string {
	if p == nil {
		return "local"
	}

	// 1. Tool-specific override
	if pool, ok := p.ToolOverrides[tool]; ok && pool != "" {
		return pool
	}

	// 2. Category route
	if cat, ok := toolCategories[tool]; ok {
		if pool, ok := p.CategoryRoutes[cat]; ok && pool != "" {
			return pool
		}
	}

	// 3. Default
	if p.Default != "" {
		return p.Default
	}

	return "local"
}

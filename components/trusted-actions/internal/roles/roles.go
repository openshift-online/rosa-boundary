// Package roles defines the action-role IDs recognized by Trusted Actions.
package roles

const (
	SREP                          = "SREP"
	ConfigurationAnomalyDetection = "ConfigurationAnomalyDetection"
	ROSAAiAgent                   = "ROSAAiAgent"
)

// All returns the role IDs the action catalog can grant.
func All() []string {
	return []string{SREP, ConfigurationAnomalyDetection, ROSAAiAgent}
}

// IsKnownID reports whether an AMS role mapping names a catalog role.
func IsKnownID(id string) bool {
	switch id {
	case SREP, ConfigurationAnomalyDetection, ROSAAiAgent:
		return true
	default:
		return false
	}
}

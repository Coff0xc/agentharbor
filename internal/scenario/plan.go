package scenario

import (
	"errors"
	"sort"
	"time"
)

// NodePlan is everything one node needs to present a consistent business role.
type NodePlan struct {
	RoleID       string            `json:"role_id"`
	Kind         string            `json:"kind"`
	Host         string            `json:"host"`
	Port         int               `json:"port"`
	Files        map[string]string `json:"files"`
	Destinations []Destination     `json:"destinations"`
	Credentials  []Credential      `json:"credential_ids"`
}

// Plan is the compiled scenario: same facts, every node, plus declared edges.
type Plan struct {
	ScenarioID string            `json:"scenario_id"`
	Revision   int               `json:"revision"`
	Hosts      map[string]string `json:"hosts"`
	Nodes      []NodePlan        `json:"nodes"`
}

// Compile validates the scenario and produces per-node content from the same
// fact set. Validation failures mean the scenario is not deployable.
func Compile(spec Spec, now time.Time) (*Plan, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	bundle, err := Generate(spec, now)
	if err != nil {
		return nil, err
	}
	roleKind := map[string]string{}
	for _, role := range spec.Roles {
		roleKind[role.ID] = role.Kind
	}
	artifacts := map[string]map[string]string{}
	for _, artifact := range bundle.Artifacts {
		for _, placement := range spec.Placements {
			if placement.ID == artifact.PlacementID {
				if artifacts[placement.RoleID] == nil {
					artifacts[placement.RoleID] = map[string]string{}
				}
				artifacts[placement.RoleID][artifact.Path] = artifact.Content
			}
		}
	}
	credentials := map[string][]Credential{}
	for _, credential := range bundle.Credentials {
		for _, placement := range spec.Placements {
			if placement.ID == credential.PlacementID {
				credentials[placement.RoleID] = append(credentials[placement.RoleID], credential)
			}
		}
	}
	plan := &Plan{ScenarioID: spec.ID, Revision: spec.Revision, Hosts: map[string]string{}}
	for _, destination := range spec.Destinations {
		plan.Hosts[destination.Host] = destination.ToRole
	}
	hostsFile := ""
	for name, role := range plan.Hosts {
		hostsFile += "127.0.0.1 " + name + " # " + role + "\n"
	}
	for _, role := range spec.Roles {
		files := map[string]string{"/etc/hosts": hostsFile}
		for path, content := range artifacts[role.ID] {
			files[path] = content
		}
		node := NodePlan{RoleID: role.ID, Kind: role.Kind, Files: files,
			Credentials: credentials[role.ID], Destinations: []Destination{}}
		for _, destination := range spec.Destinations {
			if destination.FromRole == role.ID {
				node.Destinations = append(node.Destinations, destination)
				if node.Host == "" {
					node.Host, node.Port = destination.Host, destination.Port
				}
			}
		}
		plan.Nodes = append(plan.Nodes, node)
	}
	sort.Slice(plan.Nodes, func(i, j int) bool { return plan.Nodes[i].RoleID < plan.Nodes[j].RoleID })
	// Machine checks that the graph is actually walkable and unambiguous.
	if err := verifyPlan(spec, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func verifyPlan(spec Spec, plan *Plan) error {
	kinds := map[string]string{}
	for _, node := range plan.Nodes {
		kinds[node.RoleID] = node.Kind
	}
	aiRole := ""
	for role, kind := range kinds {
		if kind == "ai" {
			aiRole = role
		}
	}
	if aiRole == "" {
		return errors.New("plan has no ai role")
	}
	for _, node := range plan.Nodes {
		if node.Kind == "ai" {
			continue
		}
		reaches := false
		for _, destination := range node.Destinations {
			if destination.ToRole == aiRole && destination.Protocol == "api" {
				reaches = true
			}
		}
		if len(node.Credentials) > 0 && !reaches {
			return errors.New("role " + node.RoleID + " cannot reach the ai role over the api protocol")
		}
	}
	for _, destination := range spec.Destinations {
		if kinds[destination.ToRole] == "" {
			return errors.New("destination points to an unknown role")
		}
	}
	return nil
}

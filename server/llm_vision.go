package server

import (
	"errors"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// visionProviderForProfile builds the image-capable provider of a profile for
// one diagram_vision job: the profile's own endpoint through the guarded model
// transport, wrapped by the LLM recorder like providerForProfile. It is not
// cached: vision calls are rare and the profile's settings are read fresh.
func (s *Server) visionProviderForProfile(id int64) (llm.Provider, error) {
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, errors.New("the chosen LLM profile could not be loaded")
	}
	prov, err := agent.NewVisionProvider(s.guardModelConfig(cfg))
	if err != nil {
		return nil, err
	}
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		return llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled), nil
	}
	return prov, nil
}

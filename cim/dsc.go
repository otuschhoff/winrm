package cim

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/otuschhoff/winrm/cimxml"
)

// DSCClassLCM is the WMI/CIM class name for the Windows PowerShell Desired State
// Configuration Local Configuration Manager.
const DSCClassLCM = "MSFT_DSCLocalConfigurationManager"

// DSCTestResult holds the decoded output of MSFT_DSCLocalConfigurationManager.TestConfiguration.
type DSCTestResult struct {
	InDesiredState             bool                    `cim:"InDesiredState"`
	ResourcesInDesiredState    []cimxml.Value          `cim:"ResourcesInDesiredState"`
	ResourcesNotInDesiredState []cimxml.Value          `cim:"ResourcesNotInDesiredState"`
	ReturnValue                string                  `cim:"-"`
	RawOutParams               map[string]cimxml.Value `cim:"-"`
}

// DSCGetConfigurationStatus invokes MSFT_DSCLocalConfigurationManager.GetConfigurationStatus.
func (c *Client) DSCGetConfigurationStatus(ctx context.Context, all bool) (*MethodResult, error) {
	return c.Invoke(ctx, DSCNamespace, DSCClassLCM, nil, "GetConfigurationStatus", map[string]any{
		"All": all,
	})
}

// DSCTestConfiguration invokes MSFT_DSCLocalConfigurationManager.TestConfiguration
// and decodes InDesiredState and resource lists.
func (c *Client) DSCTestConfiguration(ctx context.Context) (*DSCTestResult, error) {
	res, err := c.Invoke(ctx, DSCNamespace, DSCClassLCM, nil, "TestConfiguration", nil)
	if err != nil {
		return nil, err
	}
	out := &DSCTestResult{
		ReturnValue:  res.ReturnValue,
		RawOutParams: res.OutParams,
	}
	if err := res.UnmarshalOut(out); err != nil {
		return nil, fmt.Errorf("decode DSC TestConfiguration output: %w", err)
	}
	return out, nil
}

// DSCSendConfigurationApply invokes MSFT_DSCLocalConfigurationManager.SendConfigurationApply
// with the base64-encoded MOF ConfigurationData payload.
func (c *Client) DSCSendConfigurationApply(ctx context.Context, mofData []byte, force bool) (*MethodResult, error) {
	if len(mofData) == 0 {
		return nil, errors.New("DSC MOF ConfigurationData is empty")
	}
	return c.Invoke(ctx, DSCNamespace, DSCClassLCM, nil, "SendConfigurationApply", map[string]any{
		"ConfigurationData": base64.StdEncoding.EncodeToString(mofData),
		"force":             force,
	})
}

package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/YangtseSu/goTrust/core/atrust/client/authchallenge"
	"github.com/YangtseSu/goTrust/core/atrust/log"
)

type SMSLogin struct {
	Phone         string
	Domain        string
	GraphCodeFile string
}

func (m SMSLogin) AuthType() string {
	return "auth/smsCheckCode"
}

func (m SMSLogin) LoginDomain() string {
	return m.Domain
}

func (m SMSLogin) login(s *Session, info AuthInfo) error {
	phone := m.Phone
	challenge := authchallenge.CodeChallenge{
		Kind:    authchallenge.CodeSMS,
		Message: "Please enter the SMS verification code:",
	}
	if info.SubType == "sms" {
		phone = smsPhoneWithDialingCode(phone)
		challenge = authchallenge.CodeChallenge{Kind: authchallenge.CodePhone}
	}
	if err := s.loginAuthSmsCheckCode(phone, m.Domain, m.GraphCodeFile, challenge); err != nil {
		return err
	}
	s.username = smsUsername(phone, m.Domain)
	return nil
}

// smsPhoneWithDialingCode uses the portal's default dialing code for a local
// mainland China number. Other dialing codes can be supplied with a hyphen.
func smsPhoneWithDialingCode(phone string) string {
	if strings.Contains(phone, "-") {
		return strings.TrimPrefix(phone, "+")
	}
	if local, hasCode := strings.CutPrefix(phone, "+86"); hasCode && len(local) == 11 {
		return "86-" + local
	}
	if len(phone) == 11 && phone[0] != '+' {
		return "86-" + phone
	}
	return phone
}

func smsUsername(phone, domain string) string {
	return phone + "@" + domain
}

func (s *Session) loginAuthSmsCheckCode(phone, loginDomain, graphCodeFile string, challenge authchallenge.CodeChallenge) error {
	sendSmsProcess := func(graphCheckCode string) (int, error) {
		return s.sendSms(phone, loginDomain, graphCheckCode)
	}
	err := s.withGraphCheckCode(sendSmsProcess, graphCodeFile)
	if err != nil {
		return err
	}

	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return fmt.Errorf("complete primary SMS challenge: %w", err)
	}
	smsCheckCodeProcess := func(graphCheckCode string) (int, error) {
		return s.smsCheckCodeImpl(response.Code, phone, loginDomain, graphCheckCode)
	}
	return s.withGraphCheckCode(smsCheckCodeProcess, graphCodeFile)
}

func (s *Session) sendSms(phone, loginDomain, graphCheckCode string) (int, error) {
	log.Println("Perform POST /passport/v1/public/sendSms")

	data := map[string]interface{}{
		"phone":          smsUsername(phone, loginDomain),
		"graphCheckCode": graphCheckCode,
	}

	postBody, _ := json.Marshal(data)

	u := s.baseURL + "/passport/v1/public/sendSms"
	req, _ := http.NewRequest("POST", u+"?"+s.sharedParams(nil).Encode(), bytes.NewReader(postBody))
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-env", s.env)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)
	log.DebugPrintf("Received sendSms: %s", string(body))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Tips                 string `json:"tips"`
			Interval             string `json:"interval"`
			GraphCheckCodeEnable int    `json:"graphCheckCodeEnable"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, err
	}
	log.DebugPrintf("Parsed sendSms: %+v", re)
	if re.Code != 0 {
		if re.Data.GraphCheckCodeEnable == 1 {
			return re.Data.GraphCheckCodeEnable, nil
		}
		return 0, fmt.Errorf("sendSms failed with code %d: %s", re.Code, re.Message)
	}

	return re.Data.GraphCheckCodeEnable, nil
}

func (s *Session) smsCheckCodeImpl(code, phone, loginDomain, graphCheckCode string) (int, error) {
	log.Println("Perform POST /passport/v1/auth/smsCheckCode")

	data := map[string]interface{}{
		"code":  code,
		"phone": smsUsername(phone, loginDomain),
	}

	if graphCheckCode != "" {
		data["graphCheckCode"] = graphCheckCode
	}
	postBody, _ := json.Marshal(data)

	u := s.baseURL + "/passport/v1/auth/smsCheckCode"
	req, _ := http.NewRequest("POST", u+"?"+s.sharedParams(nil).Encode(), bytes.NewReader(postBody))
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-env", s.env)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)
	log.DebugPrintf("Received smsCheckCode: %s", string(body))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Ticket               string `json:"ticket"`
			GraphCheckCodeEnable int    `json:"graphCheckCodeEnable"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, err
	}
	if re.Code != 0 {
		if re.Data.GraphCheckCodeEnable == 1 {
			return re.Data.GraphCheckCodeEnable, nil
		}
		return 0, fmt.Errorf("SMS authentication failed with code %d: %s", re.Code, re.Message)
	}
	log.DebugPrintf("Parsed smsCheckCode: %+v", re)

	if re.Data.Ticket == "" && re.Data.GraphCheckCodeEnable == 0 {
		return 0, fmt.Errorf("SMS authentication succeeded without a ticket")
	}
	s.ticket = re.Data.Ticket

	return re.Data.GraphCheckCodeEnable, nil
}

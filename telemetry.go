package main

// Types returned by ps/monitor.ps1. Field tags match its compact JSON.

type psSnapshot struct {
	Time                  string      `json:"time"`
	FailedLogons          []psFailed  `json:"failedLogons"`
	Events                []psEvent   `json:"events"`
	Processes             []psProcess `json:"processes"`
	Connections           []psConn    `json:"connections"`
	Defender              *psDefender `json:"defender"`
	SecurityLogAccessible bool        `json:"securityLogAccessible"`
	Errors                []string    `json:"errors"`
}

type psFailed struct {
	RecordID    int64  `json:"recordId"`
	Time        string `json:"time"`
	User        string `json:"user"`
	Domain      string `json:"domain"`
	IP          string `json:"ip"`
	Workstation string `json:"workstation"`
	LogonType   string `json:"logonType"`
	Status      string `json:"status"`
}

type psEvent struct {
	RecordID int64             `json:"recordId"`
	ID       int               `json:"id"`
	Time     string            `json:"time"`
	Data     map[string]string `json:"data"`
}

type psProcess struct {
	Pid     int    `json:"pid"`
	Ppid    int    `json:"ppid"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Cmd     string `json:"cmd"`
	Created string `json:"created"`
}

type psConn struct {
	Remote  string `json:"remote"`
	Port    int    `json:"port"`
	Pid     int    `json:"pid"`
	Process string `json:"process"`
}

type psDefender struct {
	Available  bool    `json:"available"`
	Enabled    bool    `json:"enabled"`
	RT         bool    `json:"rt"`
	Behavior   bool    `json:"behavior"`
	IOAV       bool    `json:"ioav"`
	NIS        bool    `json:"nis"`
	SigUpdated string  `json:"sigUpdated"`
	SigAgeDays float64 `json:"sigAgeDays"`
	Error      string  `json:"error"`
}

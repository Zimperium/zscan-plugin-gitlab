#!/bin/bash

set -e

# Debug?
if [ -n "$ZSCAN_DEBUG" ]; then
  set -x
  pwd
  ls -la
fi

# Define mandatory parameters
server_url=${ZSCAN_SERVER_URL:-https://zc202.zimperium.com}
client_id=${ZSCAN_CLIENT_ID:-}
secret=${ZSCAN_CLIENT_SECRET:-}
team_name=${ZSCAN_TEAM_NAME:-Default}
input_pattern=${ZSCAN_INPUT_PATTERN:-$1}
report_format=${ZSCAN_REPORT_FORMAT:-sarif}

# Optional parameters
report_location=${ZSCAN_REPORT_LOCATION:-.}
report_file_name=${ZSCAN_REPORT_FILE_NAME:-}
wait_for_report=${ZSCAN_WAIT_FOR_REPORT:-true}
wait_interval=${ZSCAN_STATUS_POLL_INTERVAL_SECONDS:-${ZSCAN_POLLING_INTERVAL:-30}}
report_timeout=${ZSCAN_REPORT_TIMEOUT:-}
branch_name=${ZSCAN_BRANCH:-}
build_number=${ZSCAN_BUILD_NUMBER:-}
environment=${ZSCAN_ENVIRONMENT:-}
fail_on_scan_findings=${ZSCAN_FAIL_ON_SCAN_FINDINGS:-false}
scan_evaluation_mode=${ZSCAN_SCAN_EVALUATION_MODE:-any_finding}
minimum_severity=${ZSCAN_MINIMUM_SEVERITY:-low}
retry_attempts=${ZSCAN_RETRY_ATTEMPTS:-3}
retry_delay_seconds=${ZSCAN_RETRY_DELAY_SECONDS:-5}
retry_backoff_factor=${ZSCAN_RETRY_BACKOFF_FACTOR:-2}
status_timeout_minutes=${ZSCAN_STATUS_TIMEOUT_MINUTES:-}
report_timeout_minutes=${ZSCAN_REPORT_TIMEOUT_MINUTES:-20}
report_poll_interval=${ZSCAN_REPORT_POLL_INTERVAL_SECONDS:-6}
fail_on_scan_findings=$(printf '%s' "$fail_on_scan_findings" | tr '[:upper:]' '[:lower:]')
scan_evaluation_mode=$(printf '%s' "$scan_evaluation_mode" | tr '[:upper:]' '[:lower:]')
minimum_severity=$(printf '%s' "$minimum_severity" | tr '[:upper:]' '[:lower:]')


# internal constants
login_url="/api/auth/v1/api_keys/login"
refresh_token_url="/api/auth/v1/api_keys/access"
upload_url="/api/zdev-upload/public/v1/uploads/build"
status_url="/api/zdev-app/public/v1/assessments/status?buildId="
teams_url="/api/auth/public/v1/teams"
complete_upload_url="/api/zdev-app/public/v1/apps"
download_assessment_url="/api/zdev-app/public/v1/assessments"

AssessmentID=""
ciToolId="GTLB"
ciToolName="GitLab Pipeline"
max_files=5 # Maximum number of files that can match the pattern for upload.  We do not want to accidentally upload too many files.
overall_failed=false
report_formats=()

validate_integer_range() {
  local name="$1" value="$2" minimum="$3" maximum="$4"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -lt "$minimum" ] || [ "$value" -gt "$maximum" ]; then
    echo "Error: ${name} must be a whole number between ${minimum} and ${maximum}."
    exit 1
  fi
}

validate_decimal_range() {
  local name="$1" value="$2" minimum="$3" maximum="$4"
  if ! [[ "$value" =~ ^[0-9]+([.][0-9]+)?$ ]] || ! awk -v value="$value" -v minimum="$minimum" -v maximum="$maximum" \
    'BEGIN { exit !(value >= minimum && value <= maximum) }'; then
    echo "Error: ${name} must be a number between ${minimum} and ${maximum}."
    exit 1
  fi
}

configure_report_formats() {
  local normalized format invalid=false
  normalized=$(printf '%s' "$report_format" | tr ',;|\t\r\n' '      ' | tr '[:upper:]' '[:lower:]')
  if [[ " $normalized " == *" all "* ]]; then
    report_formats=(sarif json pdf)
    return
  fi

  local requested_formats=()
  read -r -a requested_formats <<< "$normalized"
  for format in "${requested_formats[@]}"; do
    case "$format" in
      json|sarif|pdf)
        local already_added=false
        local existing_format
        for existing_format in "${report_formats[@]}"; do
          [ "$existing_format" = "$format" ] && already_added=true
        done
        [ "$already_added" = true ] || report_formats+=("$format")
        ;;
      *)
        echo "Warning: Ignoring unsupported report format '$format'."
        invalid=true
        ;;
    esac
  done

  if [ "${#report_formats[@]}" -eq 0 ]; then
    if [ "$invalid" = true ]; then
      echo "Warning: No supported report formats remain; defaulting to sarif."
    fi
    report_formats=(sarif)
  fi
}

# Retries only transient HTTP responses and network errors. The curl write-out
# marker is removed before returning the response body to the caller.
curl_with_retries() {
  local result_variable="$1"
  local extra_retryable_statuses="$2"
  shift 2
  local attempt=1 delay="$retry_delay_seconds" curl_status http_status response_body result

  while [ "$attempt" -le "$retry_attempts" ]; do
    result=$(curl --silent --show-error --write-out $'\n%{http_code}' "$@" 2>/dev/null)
    curl_status=$?
    http_status="${result##*$'\n'}"
    response_body="${result%$'\n'*}"
    if [ "$curl_status" -eq 0 ]; then
      printf -v "$result_variable" '%s' "$response_body"
      CURL_HTTP_STATUS="$http_status"
      return 0
    fi

    local transient=false
    case "$http_status" in
      408|429|500|502|503|504) transient=true ;;
      404|425)
        case " $extra_retryable_statuses " in
          *" $http_status "*) transient=true ;;
        esac
        ;;
      000)
        [ "$curl_status" -ne 22 ] && transient=true
        ;;
    esac

    if [ "$transient" != true ] || [ "$attempt" -ge "$retry_attempts" ]; then
      printf -v "$result_variable" '%s' "$response_body"
      CURL_HTTP_STATUS="$http_status"
      CURL_EXIT_STATUS="$curl_status"
      return "$curl_status"
    fi

    echo "Transient network/HTTP error (HTTP ${http_status:-unknown}); retrying in ${delay}s (attempt $((attempt + 1)) of ${retry_attempts})."
    sleep "$delay"
    delay=$(awk -v delay="$delay" -v factor="$retry_backoff_factor" 'BEGIN { next_delay = delay * factor; if (next_delay > 60) next_delay = 60; printf "%g", next_delay }')
    attempt=$((attempt + 1))
  done
}

refresh_access_token() {
  local refresh_response new_access_token new_refresh_token

  if ! curl_with_retries refresh_response "" --location --request POST "${server_url}${refresh_token_url}" \
    --header 'Content-Type: application/json' \
    --fail \
    --data-raw "{ \"refreshToken\": \"${refresh_token}\" }"; then
    return 1
  fi

  new_access_token=$(echo "$refresh_response" | jq -r '.accessToken // empty')
  if [ -z "$new_access_token" ]; then
    echo "Error: token refresh response did not contain an access token."
    return 1
  fi

  new_refresh_token=$(echo "$refresh_response" | jq -r '.refreshToken // empty')
  access_token=$new_access_token
  [ -z "$new_refresh_token" ] || refresh_token=$new_refresh_token
  AUTH_HEADER="Authorization: Bearer ${access_token}"
}

curl_with_auth_refresh() {
  local result_variable="$1" extra_retryable_statuses="$2" request_status request_exit_status
  local index
  local -a request_args
  shift 2
  request_args=("$@")

  if curl_with_retries "$result_variable" "$extra_retryable_statuses" "${request_args[@]}"; then
    return 0
  fi

  request_status="$CURL_HTTP_STATUS"
  request_exit_status="$CURL_EXIT_STATUS"
  if [ "$request_status" != 401 ]; then
    return "$request_exit_status"
  fi

  echo "Received HTTP 401; refreshing access token and retrying the request once."
  if ! refresh_access_token; then
    echo "Error: unable to refresh access token after HTTP 401."
    CURL_HTTP_STATUS="$request_status"
    CURL_EXIT_STATUS="$request_exit_status"
    return "$request_exit_status"
  fi

  for index in "${!request_args[@]}"; do
    case "${request_args[index]}" in
      "Authorization: Bearer "*) request_args[index]="$AUTH_HEADER" ;;
    esac
  done
  curl_with_retries "$result_variable" "$extra_retryable_statuses" "${request_args[@]}"
}

download_report_file() {
  local output_file="$1" report_url="$2"
  local end_time=$(( $(date +%s) + report_timeout_minutes * 60 ))

  while [ "$(date +%s)" -lt "$end_time" ]; do
    rm -f -- "$output_file"
    if curl_with_auth_refresh ignored_response "404 425" --fail -o "$output_file" \
      -H "${AUTH_HEADER}" "$report_url"; then
      if [ -s "$output_file" ]; then
        return 0
      fi
      echo "Error: report download returned an empty file: '$output_file'."
      return 1
    fi

    case "$CURL_HTTP_STATUS" in
      404|425|408|429|500|502|503|504|000)
        echo "Report is not ready (HTTP ${CURL_HTTP_STATUS}); retrying in ${report_poll_interval}s."
        sleep "$report_poll_interval"
        ;;
      *)
        return 1
        ;;
    esac
  done

  echo "Error: timed out after ${report_timeout_minutes} minute(s) waiting for report."
  return 1
}

fetch_pdf_report_url() {
  local end_time=$(( $(date +%s) + report_timeout_minutes * 60 ))
  while [ "$(date +%s)" -lt "$end_time" ]; do
    if curl_with_auth_refresh response "404 425" --fail \
      -H "${AUTH_HEADER}" "${server_url}${download_assessment_url}/${AssessmentID}/report"; then
      report_url=$(echo "$response" | jq -r '.cdn_link // empty' 2>/dev/null)
      if [ -n "$report_url" ]; then
        return 0
      fi
      echo "Error: PDF report metadata did not contain a report URL."
      return 1
    fi

    case "$CURL_HTTP_STATUS" in
      404|425|408|429|500|502|503|504|000)
        echo "PDF report metadata is not ready (HTTP ${CURL_HTTP_STATUS}); retrying in ${report_poll_interval}s."
        sleep "$report_poll_interval"
        ;;
      *)
        return 1
        ;;
    esac
  done

  echo "Error: timed out after ${report_timeout_minutes} minute(s) waiting for PDF report metadata."
  return 1
}

print_json_findings_summary() {
  local report_file="$1"
  local summary

  if ! summary=$(jq -r '
    def severity:
      (if (.severity | type) == "string" then (.severity | ascii_downcase)
       elif (.severityOrdinal | type) == "number" then
         ["informational", "low", "medium", "high", "critical", "best practices"][.severityOrdinal] // "unknown"
       else "unknown" end) as $value |
      if ["critical", "high", "medium", "low", "informational", "best practices"] | index($value)
      then $value
      else "unknown"
      end;
    [{key: "critical", label: "Critical"}, {key: "high", label: "High"}, {key: "medium", label: "Medium"}, {key: "low", label: "Low"}, {key: "informational", label: "Informational"}, {key: "best practices", label: "Best Practices"}, {key: "unknown", label: "Unknown"}] as $severity_order |
    (.findings | if type == "array" then . else error("missing findings array") end) as $findings |
    (reduce ($findings[]?) as $finding ({}; ($finding | severity) as $value | .[$value] = ((.[$value] // {total: 0, unaccepted: 0}) | .total += 1 | if $finding.accepted_status == false then .unaccepted += 1 else . end))) as $counts |
    "Findings summary:",
    ($severity_order[] | "  \(.label): total=\($counts[.key].total // 0), unaccepted=\($counts[.key].unaccepted // 0)"),
    "  Total: \($findings | length)"
  ' "$report_file"); then
    echo "Error: downloaded file '$report_file' is not a valid zScan JSON report."
    return 1
  fi

  printf '%s\n' "$summary" | sed 's/ : /: /'

  if [ "$fail_on_scan_findings" = true ]; then
    local evaluation minimum_rank
    case "$minimum_severity" in
      informational) minimum_rank=0 ;;
      low) minimum_rank=1 ;;
      medium) minimum_rank=2 ;;
      high) minimum_rank=3 ;;
      critical) minimum_rank=4 ;;
      *) echo "Error: ZSCAN_MINIMUM_SEVERITY must be informational, low, medium, high, or critical."; return 1 ;;
    esac
    if [ "$scan_evaluation_mode" != "any_finding" ] && [ "$scan_evaluation_mode" != "unaccepted_finding_only" ]; then
      echo "Error: ZSCAN_SCAN_EVALUATION_MODE must be any_finding or unaccepted_finding_only."
      return 1
    fi

    if ! evaluation=$(jq -r --arg mode "$scan_evaluation_mode" --argjson threshold "$minimum_rank" '
      def severity_name:
        if (.severity | type) == "string" then (.severity | ascii_downcase)
        elif (.severityOrdinal | type) == "number" then
          ["informational", "low", "medium", "high", "critical", "best practices"][.severityOrdinal] // "unknown"
        else "unknown" end;
      def rank:
        severity_name as $s |
        if $s == "informational" then 0 elif $s == "low" then 1
        elif $s == "medium" then 2 elif $s == "high" then 3
        elif $s == "critical" then 4 else -1 end;
      .findings | any(.[]; rank >= $threshold and rank >= 0 and
        (severity_name != "best practices") and
        ($mode != "unaccepted_finding_only" or .accepted_status == false))
    ' "$report_file"); then
      echo "Error: unable to evaluate findings in '$report_file'."
      return 1
    fi
    if [ "$evaluation" = true ]; then
      echo "Error: scan findings met the configured criteria (mode=${scan_evaluation_mode}, minimum severity=${minimum_severity})."
      overall_failed=true
    else
      echo "Scan findings did not meet the configured criteria (mode=${scan_evaluation_mode}, minimum severity=${minimum_severity})."
    fi
  fi
}

# Input Validation
# Input pattern must be specified
if [ -z "$input_pattern" ]; then
  echo "Error: Please provide the path pattern to the APK/IPA files in the plugin settings or as a command-line argument."
  exit 1
fi

# Find matching files in the current directory only
files=$(ls -d $input_pattern)

# Check if any files match the pattern
if [ -z "$files" ]; then
  echo "Error: No files matching the pattern '$input_pattern' found."
  exit 1
fi

# Convert the space-separated list of files into an array
input_files=($files)

# Check if too many files match the pattern
file_count=${#input_files[@]}
if [ "$file_count" -gt "$max_files" ]; then
  echo "Error: More than '$max_files' files match the pattern '$input_pattern'. Please narrow down the search pattern."
  exit 1
fi

# Credentials must be specified
if [ -z "$client_id" ] || [ -z "$secret" ]; then
  echo "Error: Please provide client id and secret via environment variables. Refer to the documentation for details."
  exit 1
fi

# Report formats accept a comma- or whitespace-separated list.
configure_report_formats

validate_integer_range ZSCAN_RETRY_ATTEMPTS "$retry_attempts" 1 10
validate_integer_range ZSCAN_RETRY_DELAY_SECONDS "$retry_delay_seconds" 0 60
validate_decimal_range ZSCAN_RETRY_BACKOFF_FACTOR "$retry_backoff_factor" 1 5
validate_integer_range ZSCAN_REPORT_TIMEOUT_MINUTES "$report_timeout_minutes" 1 180
validate_integer_range ZSCAN_REPORT_POLL_INTERVAL_SECONDS "$report_poll_interval" 1 120

if [ -n "${ZSCAN_STATUS_POLL_INTERVAL_SECONDS:-}" ]; then
  validate_integer_range ZSCAN_STATUS_POLL_INTERVAL_SECONDS "$wait_interval" 5 300
elif [ -n "${ZSCAN_POLLING_INTERVAL:-}" ]; then
  validate_integer_range ZSCAN_POLLING_INTERVAL "$wait_interval" 30 300
fi

if [ -n "$status_timeout_minutes" ]; then
  validate_integer_range ZSCAN_STATUS_TIMEOUT_MINUTES "$status_timeout_minutes" 1 360
  status_timeout=$((status_timeout_minutes * 60))
elif [ -n "$report_timeout" ]; then
  if ! [[ "$report_timeout" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: ZSCAN_REPORT_TIMEOUT must be a positive number of seconds."
    exit 1
  fi
  status_timeout="$report_timeout"
else
  status_timeout=2700
fi

if [ "$fail_on_scan_findings" != true ] && [ "$fail_on_scan_findings" != false ]; then
  echo "Error: ZSCAN_FAIL_ON_SCAN_FINDINGS must be true or false."
  exit 1
fi
if [ "$fail_on_scan_findings" = true ]; then
  if [ "$wait_for_report" != true ]; then
    echo "Error: ZSCAN_FAIL_ON_SCAN_FINDINGS requires ZSCAN_WAIT_FOR_REPORT=true."
    exit 1
  fi
  case "$minimum_severity" in
    informational|low|medium|high|critical) ;;
    *) echo "Error: ZSCAN_MINIMUM_SEVERITY must be informational, low, medium, high, or critical."; exit 1 ;;
  esac
  case "$scan_evaluation_mode" in
    any_finding|unaccepted_finding_only) ;;
    *) echo "Error: ZSCAN_SCAN_EVALUATION_MODE must be any_finding or unaccepted_finding_only."; exit 1 ;;
  esac
fi

# Remove trailing spaces
server_url="${server_url%% *}"
# Remove trailing slash from the URL
server_url="${server_url%/}"
echo "Using zConsole at ${server_url}."

# Execute the curl command with the server URL to login
if ! curl_with_retries response "" --location --request POST "${server_url}${login_url}" \
-H 'Content-Type: application/json' \
--fail \
--data-raw "{ \"clientId\": \"$client_id\", \"secret\": \"${secret}\" }"; then
  echo "Error: unable to obtain access token (HTTP ${CURL_HTTP_STATUS:-unknown})."
  exit 3
fi

# Check whether the response contains the required token fields.
if [[ -n "$response" ]]; then
  access_token=$(echo "$response" | jq -r '.accessToken // empty')
  refresh_token=$(echo "$response" | jq -r '.refreshToken // empty')
else
  access_token=""
  refresh_token=""
fi

# Check if access token is found
if [[ -n "$access_token" ]]; then
  if [ -n "$ZSCAN_DEBUG" ]; then
    echo "Extracted access token: ${access_token}"
  else
    echo "Extracted access token: ${access_token:0:10}..."
  fi
else
  echo "Error: access token not found in response."
  exit 3
fi

# Construct the Authorization header with Bearer token
AUTH_HEADER="Authorization: Bearer ${access_token}"

echo "Processing ${file_count} files matching the pattern '${input_pattern}'."

# Iterate over matching files and upload each one
for input_file in "${input_files[@]}"; do
  echo "Uploading Binary: ${input_file}"

  if curl_with_auth_refresh response "" --fail -X POST \
    -H "${AUTH_HEADER}" \
    -F "buildFile=@${input_file}" \
    -F "buildNumber=${build_number}" \
    -F "environment=${environment}" \
    -F "branchName=${branch_name}" \
    -F "ciToolId=${ciToolId}" \
    -F "ciToolName=${ciToolName}" \
    "${server_url}${upload_url}"; then

    if ! formatted_json=$(echo "$response" | jq .); then
      echo "Error: upload of '${input_file}' returned a malformed response."
      overall_failed=true
      continue
    fi

    zdevAppId=$(echo "$formatted_json" | jq -r '.zdevAppId')
    buildId=$(echo "$formatted_json" | jq -r '.buildId')
    buildUploadedAt=$(echo "$formatted_json" | jq -r '.buildUploadedAt')
    appBuildVersion=$(echo "$formatted_json" | jq -r '.zdevUploadResponse.appBuildVersion')
    uploadedBy=$(echo "$formatted_json" | jq -r '.uploadMetadata.uploadedBy')
    bundleIdentifier=$(echo "$formatted_json" | jq -r '.zdevUploadResponse.bundleIdentifier')
    appVersion=$(echo "$formatted_json" | jq -r '.zdevUploadResponse.appVersion')

    if [ -z "$buildId" ] || [ "$buildId" = null ] || [ -z "$buildUploadedAt" ] || [ "$buildUploadedAt" = null ] || \
      [ -z "$appBuildVersion" ] || [ "$appBuildVersion" = null ] || [ -z "$bundleIdentifier" ] || [ "$bundleIdentifier" = null ] || \
      [ -z "$appVersion" ] || [ "$appVersion" = null ]; then
      echo "Error: Failed to extract buildId or buildUploadedAt from response."
      overall_failed=true
      continue
    fi

    echo "Successfully uploaded Binary: ${input_file}"
    echo "buildId: $buildId"
    echo "buildUploadedAt: $buildUploadedAt"
    echo "buildNumber (appBuildVersion): $appBuildVersion"
    echo "bundleIdentifier: $bundleIdentifier"
    echo "appVersion: $appVersion"
  else
    echo "Error: Failed to upload '${input_file}' after ${retry_attempts} attempt(s) (HTTP ${CURL_HTTP_STATUS:-unknown})."
    overall_failed=true
    continue
  fi

  # Assign to a team if this is a new application - teamId is null
  teamId=$(echo "$formatted_json" | jq -r '.teamId')
  if [ "$teamId" = "null" ]; then
    echo "Assigning the application to team $team_name."

    if ! curl_with_auth_refresh teams_response "" --fail --location --request GET "${server_url}${teams_url}" \
      --header "${AUTH_HEADER}"; then
      echo "Warning: Failed to retrieve the team list (HTTP ${CURL_HTTP_STATUS:-unknown}); continuing with scan."
    else
      if ! teams_json=$(echo "$teams_response" | jq .); then
        echo "Warning: team list response was malformed; continuing with scan."
        teams_json='{"content":[]}'
      fi
      teamId=$(echo "$teams_json" | jq -r --arg team_name "$team_name" '.content[] | select(.name==$team_name) | .id')
      if [ -z "$teamId" ]; then
        teamId=$(echo "$teams_json" | jq -r '.content[] | select(.name=="Default") | .id')
      fi

      if [ -z "$teamId" ] || [ "$teamId" = null ]; then
        echo "Warning: Could not find team '$team_name' or the Default team; continuing with scan."
      else
        echo "Assigning application to team '$team_name' (ID: $teamId)."
        if ! curl_with_auth_refresh second_response "" --fail --location --request PUT "${server_url}${complete_upload_url}/${zdevAppId}/upload" \
          --header "Content-Type: application/json" \
          --header "${AUTH_HEADER}" \
          --data "{
            \"teamId\": \"${teamId}\",
            \"buildNumber\": \"${appBuildVersion}\"
          }"; then
          echo "Warning: Failed to assign the application to team '$team_name' (HTTP ${CURL_HTTP_STATUS:-unknown}); continuing with scan."
        fi
      fi
    fi
  elif [ -n "$teamId" ]; then
    echo "Application already belongs to team ID: $teamId."
  fi

  if [ "$wait_for_report" != "true" ]; then
    echo "ZSCAN_WAIT_FOR_REPORT is not set. We're done!"
    continue
  fi

  # Wait for the scan status to become available. This prevents unnecessary 404 errors when polling for the scan status immediately after upload.
  sleep "$wait_interval"

  end_time=$(( $(date +%s) + status_timeout ))
  ScanStatus="Submitted"
  malformed_status_count=0
  while [ "$(date +%s)" -lt "$end_time" ]; do
    if curl_with_auth_refresh response "404" --fail -X GET \
      -H "${AUTH_HEADER}" \
      -H "Content-Type: application/json" \
      "${server_url}${status_url}${buildId}"; then
      formatted_json=$(echo "$response" | jq . 2>/dev/null) || formatted_json=""
      ScanStatus=$(echo "$formatted_json" | jq -r '.zdevMetadata.analysis // empty' 2>/dev/null || true)

      if [ "$ScanStatus" = "Done" ]; then
        malformed_status_count=0
        AssessmentID=$(echo "$formatted_json" | jq -r '.id // empty')
        if [ -n "$AssessmentID" ]; then
          echo "Scan ${AssessmentID} is Done."
          break
        fi
        echo "Error: Assessment status reported Done without an assessment ID."
        overall_failed=true
        break
      elif [ "$ScanStatus" = "Failed" ]; then
        echo "Error: zScan analysis reported Failed for buildId ${buildId}."
        overall_failed=true
        break
      elif [ -n "$ScanStatus" ]; then
        malformed_status_count=0
        echo "Scan is not completed. Status: ${ScanStatus}."
      else
        malformed_status_count=$((malformed_status_count + 1))
        echo "Warning: Assessment status response was malformed; will retry."
        if [ "$malformed_status_count" -ge "$retry_attempts" ]; then
          echo "Error: assessment status was malformed ${malformed_status_count} consecutive time(s)."
          overall_failed=true
          break
        fi
      fi
    else
      case "$CURL_HTTP_STATUS" in
        404|408|429|500|502|503|504|000)
          echo "Assessment status is not ready yet (HTTP ${CURL_HTTP_STATUS})."
          ;;
        *)
          echo "Error: Failed to check assessment status (HTTP ${CURL_HTTP_STATUS:-unknown})."
          overall_failed=true
          break
          ;;
      esac
    fi
    sleep "$wait_interval"
  done

  if [[ ${ScanStatus} != "Done" ]]; then
    if [ "$ScanStatus" != "Failed" ]; then
      echo "Error: Timed out waiting for assessment status after ${status_timeout} seconds."
    fi
    overall_failed=true
    continue
  fi

  echo "Refreshing access token..."
  prev_access_token=$access_token
  if ! refresh_access_token; then
    echo "Warning: unable to refresh access token; reusing the existing token."
    access_token=$prev_access_token
    AUTH_HEADER="Authorization: Bearer ${access_token}"
  fi

  if [ "${#report_formats[@]}" -eq 1 ]; then
    if [ -n "$report_file_name" ]; then
      OUTPUT_FILE="$report_location/$report_file_name"
    else
      OUTPUT_FILE="$report_location/zscan-results-${AssessmentID}.${report_formats[0]}"
    fi
  fi

  if [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -gt 1 ]; then
    report_file_base="${report_file_name%.*}"
  fi

  JSON_OUTPUT_FILE="$report_location/zscan-results-${AssessmentID}.json"
  if [[ " ${report_formats[*]} " == *" json "* ]]; then
    if [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -eq 1 ]; then
      JSON_OUTPUT_FILE="$OUTPUT_FILE"
    elif [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -gt 1 ]; then
      JSON_OUTPUT_FILE="$report_location/${report_file_base}.json"
    fi
  fi

  if ! download_report_file "${JSON_OUTPUT_FILE}" "${server_url}${download_assessment_url}/${AssessmentID}/json"; then
    rm -f -- "${JSON_OUTPUT_FILE}"
    echo "Error: failed to retrieve JSON assessment '${AssessmentID}'."
    overall_failed=true
    continue
  fi

  if ! print_json_findings_summary "${JSON_OUTPUT_FILE}"; then
    rm -f "${JSON_OUTPUT_FILE}"
    overall_failed=true
    continue
  fi

  for requested_format in "${report_formats[@]}"; do
    case "$requested_format" in
      json)
        OUTPUT_FILE="$JSON_OUTPUT_FILE"
        ;;
      sarif)
        OUTPUT_FILE="$report_location/zscan-results-${AssessmentID}.sarif"
        if [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -gt 1 ]; then
          OUTPUT_FILE="$report_location/${report_file_base}.sarif"
        elif [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -eq 1 ]; then
          OUTPUT_FILE="$report_location/$report_file_name"
        fi
        if ! download_report_file "$OUTPUT_FILE" "${server_url}${download_assessment_url}/${AssessmentID}/sarif"; then
          rm -f -- "$OUTPUT_FILE"
          echo "Error: failed to retrieve SARIF assessment '${AssessmentID}'."
          overall_failed=true
          continue
        fi
        ;;
      pdf)
        OUTPUT_FILE="$report_location/zscan-results-${AssessmentID}.pdf"
        if [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -gt 1 ]; then
          OUTPUT_FILE="$report_location/${report_file_base}.pdf"
        elif [ -n "$report_file_name" ] && [ "${#report_formats[@]}" -eq 1 ]; then
          OUTPUT_FILE="$report_location/$report_file_name"
        fi
        if ! fetch_pdf_report_url; then
          overall_failed=true
          continue
        fi
        if ! download_report_file "$OUTPUT_FILE" "$report_url"; then
          rm -f -- "$OUTPUT_FILE"
          echo "Error: failed to download PDF report."
          overall_failed=true
          continue
        fi
        ;;
    esac

    if [ ! -s "$OUTPUT_FILE" ]; then
      echo "Error: report file '$OUTPUT_FILE' was not created or is empty."
      overall_failed=true
      continue
    fi
    echo "Assessment for file $input_file saved to: $OUTPUT_FILE"
  done

  if [[ " ${report_formats[*]} " != *" json "* ]]; then
    echo "JSON findings summary saved to: ${JSON_OUTPUT_FILE}"
  fi
done

echo "Finished processing all files."
if [ "$overall_failed" = true ]; then
  exit 1
fi

if [ -n "$ZSCAN_DEBUG" ]; then
  ls -la
fi
exit 0

// =============================================================
// utils/csvExport.js — CSV generation helper
// =============================================================
'use strict';

/**
 * buildCSV
 * Converts an array of flat objects to a CSV string.
 * Handles commas, quotes, and newlines inside field values.
 *
 * @param  {Object[]} records - Array of row objects
 * @param  {string[]} [fields] - Column names (defaults to keys of first record)
 * @returns {string} CSV string (UTF-8, with BOM for Excel compatibility)
 */
function buildCSV(records, fields) {
  if (!records || !records.length) return '';

  const cols = fields || Object.keys(records[0]);

  const escape = (val) => {
    if (val === null || val === undefined) return '';
    const str = String(val);
    // Wrap in quotes if the value contains comma, quote, or newline
    if (str.includes(',') || str.includes('"') || str.includes('\n')) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };

  const header = cols.map(escape).join(',');
  const rows   = records.map(r => cols.map(c => escape(r[c])).join(','));

  // UTF-8 BOM (\uFEFF) ensures Excel opens the file correctly
  return '\uFEFF' + [header, ...rows].join('\n');
}

/**
 * buildAttendanceCSV
 * Convenience wrapper that formats attendance records into a
 * pre-defined column layout for the dissertation export feature.
 *
 * @param  {Object[]} records - Raw DB rows from attendance query
 * @returns {string} CSV string ready to send as HTTP response
 */
function buildAttendanceCSV(records) {
  const fields = [
    'Student Name',
    'Email',
    'Banner ID',
    'Module',
    'Session Date',
    'Check-in Time (UTC)',
    'Late',
    'Network',
  ];

  const mapped = records.map(r => ({
    'Student Name'        : r.full_name  || '',
    'Email'               : r.email      || '',
    'Banner ID'           : r.banner_id  || '',
    'Module'              : r.module_code || '',
    'Session Date'        : r.session_date
                              ? new Date(r.session_date).toLocaleDateString('en-GB')
                              : '',
    'Check-in Time (UTC)' : r.check_in_time
                              ? new Date(r.check_in_time).toISOString().replace('T', ' ').slice(0, 19)
                              : '',
    'Late'                : r.is_late     ? 'Yes' : 'No',
    'Network'             : r.network_flag ? 'Off-campus' : 'On-campus',
  }));

  return buildCSV(mapped, fields);
}

module.exports = { buildCSV, buildAttendanceCSV };

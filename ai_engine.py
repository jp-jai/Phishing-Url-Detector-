"""
AI Correlation Engine
Uses Claude AI to analyze and correlate forensic findings
"""
import anthropic
from config import Config
import json


class AIEngine:
    def __init__(self):
        self.client = None
        if Config.ANTHROPIC_API_KEY:
            self.client = anthropic.Anthropic(api_key=Config.ANTHROPIC_API_KEY)
    
    def analyze_timeline(self, timeline_data, statistics):
        """Use AI to analyze timeline for suspicious patterns"""
        if not self.client:
            return self._generate_fallback_analysis("timeline", timeline_data, statistics)
        
        # Prepare timeline summary for AI
        timeline_summary = self._prepare_timeline_summary(timeline_data, statistics)
        
        prompt = f"""Analyze this forensic timeline and identify suspicious sequences, abnormal gaps, or potential attack patterns.

Timeline Statistics:
{json.dumps(statistics, indent=2)}

Recent Events (sample):
{timeline_summary}

Provide:
1. Suspicious behavior patterns identified
2. Risk score (0-100)
3. Brief explanation of findings
4. Recommendations

Format your response as JSON with keys: suspicious_patterns, risk_score, explanation, recommendations"""
        
        try:
            response = self.client.messages.create(
                model=Config.AI_MODEL,
                max_tokens=1000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            return self._parse_ai_response(response.content[0].text)
        except Exception as e:
            return {"error": f"AI analysis failed: {str(e)}"}
    
    def analyze_anti_forensics(self, anti_forensics_results):
        """Use AI to evaluate anti-forensic techniques"""
        if not self.client:
            return self._generate_fallback_analysis("anti_forensics", anti_forensics_results)
        
        prompt = f"""Based on these log anomalies and forensic findings, evaluate whether anti-forensic techniques may have been used.

Findings:
{json.dumps(anti_forensics_results, indent=2)}

Provide:
1. Assessment of anti-forensic activity
2. Severity level (LOW/MEDIUM/HIGH)
3. Specific techniques likely used
4. Confidence level in assessment

Format as JSON with keys: assessment, severity, techniques_identified, confidence"""
        
        try:
            response = self.client.messages.create(
                model=Config.AI_MODEL,
                max_tokens=1000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            return self._parse_ai_response(response.content[0].text)
        except Exception as e:
            return {"error": f"AI analysis failed: {str(e)}"}
    
    def analyze_memory(self, memory_results):
        """Use AI to analyze memory findings"""
        if not self.client:
            return self._generate_fallback_analysis("memory", memory_results)
        
        prompt = f"""Analyze this memory process list and findings to identify possible malicious behavior.

Memory Analysis Results:
{json.dumps(memory_results, indent=2)}

Identify:
1. Potential malware indicators
2. Credential dumping signs
3. Code injection indicators
4. Overall threat assessment

Format as JSON with keys: malware_indicators, credential_dumping, code_injection, threat_level, explanation"""
        
        try:
            response = self.client.messages.create(
                model=Config.AI_MODEL,
                max_tokens=1000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            return self._parse_ai_response(response.content[0].text)
        except Exception as e:
            return {"error": f"AI analysis failed: {str(e)}"}
    
    def correlate_findings(self, timeline_analysis, anti_forensics_analysis, memory_analysis):
        """Correlate all findings and reconstruct attack narrative"""
        if not self.client:
            return self._generate_fallback_correlation(timeline_analysis, anti_forensics_analysis, memory_analysis)
        
        prompt = f"""Correlate these forensic findings and reconstruct the likely attack sequence.

Timeline Analysis:
{json.dumps(timeline_analysis, indent=2)}

Anti-Forensics Analysis:
{json.dumps(anti_forensics_analysis, indent=2)}

Memory Analysis:
{json.dumps(memory_analysis, indent=2)}

Provide:
1. Attack timeline narrative (chronological reconstruction)
2. Overall risk rating (LOW/MEDIUM/HIGH)
3. Confidence level (0-100)
4. Key indicators of compromise
5. Recommended next actions

Format as JSON with keys: attack_narrative, risk_rating, confidence, iocs, recommendations"""
        
        try:
            response = self.client.messages.create(
                model=Config.AI_MODEL,
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            return self._parse_ai_response(response.content[0].text)
        except Exception as e:
            return {"error": f"AI correlation failed: {str(e)}"}
    
    def _prepare_timeline_summary(self, timeline_data, statistics):
        """Prepare timeline summary for AI analysis"""
        if not timeline_data:
            return "No timeline data available"
        
        # Get first 10 and last 10 events
        sample_size = min(10, len(timeline_data))
        sample_events = timeline_data[:sample_size] + timeline_data[-sample_size:]
        
        summary = []
        for event in sample_events[:20]:  # Max 20 events
            summary.append(f"{event['timestamp']} - {event['event_type']}: {event['description'][:100]}")
        
        return "\n".join(summary)
    
    def _parse_ai_response(self, response_text):
        """Parse AI response, handling both JSON and text formats"""
        try:
            # Try to extract JSON from response
            import re
            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
            else:
                return {"raw_response": response_text}
        except:
            return {"raw_response": response_text}
    
    def _generate_fallback_analysis(self, analysis_type, *args):
        """Generate fallback analysis when AI is not available"""
        if analysis_type == "timeline":
            return {
                "suspicious_patterns": ["Manual review required - AI not configured"],
                "risk_score": 50,
                "explanation": "AI analysis unavailable. Configure ANTHROPIC_API_KEY for enhanced analysis.",
                "recommendations": ["Review timeline manually", "Enable AI analysis for better insights"]
            }
        elif analysis_type == "anti_forensics":
            return {
                "assessment": "Manual review required - AI not configured",
                "severity": "MEDIUM",
                "techniques_identified": ["Unable to determine without AI analysis"],
                "confidence": 0
            }
        elif analysis_type == "memory":
            return {
                "malware_indicators": ["Manual review required"],
                "credential_dumping": "Unknown",
                "code_injection": "Unknown",
                "threat_level": "MEDIUM",
                "explanation": "AI analysis unavailable. Configure ANTHROPIC_API_KEY."
            }
        
        return {"error": "AI analysis not available"}
    
    def _generate_fallback_correlation(self, *args):
        """Generate fallback correlation when AI is not available"""
        return {
            "attack_narrative": "AI correlation unavailable. Configure ANTHROPIC_API_KEY for automated attack reconstruction.",
            "risk_rating": "MEDIUM",
            "confidence": 0,
            "iocs": ["Manual analysis required"],
            "recommendations": [
                "Enable AI analysis by configuring ANTHROPIC_API_KEY",
                "Review findings manually",
                "Consult with forensic analyst"
            ]
        }

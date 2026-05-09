import axios from "axios";

const API = axios.create({
  baseURL: process.env.REACT_APP_API_URL || "http://localhost:8000",
  timeout: 10000,
});

// Attach API key to every request
API.interceptors.request.use((config) => {
  const key = process.env.REACT_APP_API_KEY || "change-me";
  config.headers["x-api-key"] = key;
  return config;
});

API.interceptors.response.use(
  (response) => response,
  (error) => {
    console.error("API error:", error.message);
    return Promise.reject(error);
  }
);

export default API;
